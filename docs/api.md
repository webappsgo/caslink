# API Reference

Caslink provides a JSON REST API, a GraphQL endpoint, and server-rendered pages. The API version prefix defaults to `/api/v1` and is configured by `server.api_version`. The unauthenticated `GET /api/autodiscover` endpoint returns the running version, API version, public origins, exposed overlay addresses, verified CLI release versions, and minimum client versions (empty when no minimum is enforced). It does not disclose the admin path or configuration schema.

## Documentation and response format

Node identity settings are available at `GET`/`PATCH /nodes/settings`;
they include the local node ID, display name, and validated public HTTPS URL.
User consent GET/PATCH/import and password,
TOTP, recovery-key, and passkey reauthentication are mounted. Personal-data
requests use encrypted mode-0600 export files and scheduler-driven export,
deletion, and retention workers. Deletion removes user-owned database rows in
one transaction, rejects organization owners, and preserves only an opaque
request subject. A new deletion request returns a random status capability
once; only its SHA-256 digest is stored, and a CSRF-protected no-JavaScript
status form consumes it once after account deletion. Format-1 exports include
the account profile, preferences, consent history, uploaded avatar variants,
owned links and aggregate click statistics, cached QR codes, organization
memberships, user-owned custom-domain metadata, account notifications, and the
signed-in user's billing profile, subscriptions, invoices, usage, and history.
Request history and non-secret session metadata are also included; session
identifiers and data-request subject mappings are omitted. Credential hashes,
verification tokens, SSL private material, and other authentication secrets
are excluded. The server-rendered
`/users/data/export` page provides CSRF-protected no-JavaScript forms for
export, deletion, request history, downloads, and queued cancellation. The
authenticated `/users/data/requests/{request_id}` page shows one
request's state; access is limited to its owning account. The separate
`/users/data/requests/{request_id}/status` page uses the one-time capability
after account deletion. Check the live OpenAPI
document for routes currently registered by this build; do not treat a route
described below as available unless it appears there.

- OpenAPI JSON: `/api/swagger` and `{api_base_path}/server/swagger`.
- The OpenAPI `servers[0].url` is resolved for each request with the same validated public origin and base-path rules used by the application; an unresolved public origin omits the `servers` entry.
- Browser API documentation: `/server/docs/swagger`.
- OpenAPI descriptions and the Swagger page shell follow the active request language. Use `?lang=<supported-code>` for a response, or rely on the language cookie and `Accept-Language` fallback.
- GraphQL console: `/server/docs/graphql`.
- GraphQL query endpoints: `/api/graphql` and `{api_base_path}/server/graphql` accept public-data queries by POST or GET. GraphQL has no mutations and does not expose owner-, operator-, or token-gated data; use the authenticated REST routes for those reads and all writes.

Successful JSON responses use `{ "ok": true, "data": ... }`. Errors use `{ "ok": false, "error": "CODE", "message": "..." }`. JSON responses use two-space indentation and exactly one trailing newline. API routes default to JSON; `.txt` paths take precedence over `Accept`, and API routes also support explicit `Accept: text/plain` and automatic text output for HTTP tools and text browsers. A JSON request takes priority over those automatic client classes. Frontend routes default to HTML and support formatted text for explicit `Accept: text/plain` and detected HTTP tools; explicit `Accept: text/html` keeps HTML. Text browsers receive a server-rendered HTML response with scripts, JavaScript event handlers, and JavaScript-only controls removed while standard links and forms remain available. HTTP tool text includes headings, numbered and bulleted lists, links, and ASCII tables, wrapped at 80 columns; scripts, styles, and form controls are omitted. `/server/{admin_path}/**` pages stay HTML for every client; text browsers receive the no-JavaScript HTML variant. `Accept` and `User-Agent` are included in `Vary` on negotiated responses. Frontend `Accept: application/json` pairing and route-specific API text serialization are still tracked in TODO.AI.md. CSRF applies only to state-changing frontend forms; backend API routes never issue or validate CSRF tokens and use route-specific authentication. Health endpoints are an explicit exception: their JSON body is the bare health payload, including `status`, `features`, and `checks`, without the `{ "ok", "data" }` envelope. Health `checks` also contains one `blocklist_{id}` key per configured source; stale or unavailable blocklist data changes overall status to `degraded` while the service remains available.

## Authentication

Send tokens in `Authorization: Bearer <token>`. Tokens are shown once when created or rotated and stored as SHA-256 hashes. A saved token is shown as its type prefix, an opaque mask, and its final four characters; only the prefix and final four are stored for display. `adm_` tokens are for server administration, `usr_` tokens for user operations, and `org_` tokens for organization-scoped access. A user token cannot access server-admin routes. Signed-in users can create, revoke, and rotate tokens in the no-JavaScript page at `/users/tokens`; rotation uses `POST /users/tokens/{token_id}/rotate`, invalidates the old value immediately, and reveals the replacement once after redirect. Bearer clients use `{api_base_path}/users/tokens` with `name`, optional `scope` (`global` by default, or `read-write`/`read`), and optional `expires_in_days`. `POST {api_base_path}/users/tokens/{token_id}/rotate` returns the same token ID and the replacement plaintext once; another user's token returns `404`. Creation and rotation responses use the standard response envelope and `Cache-Control: no-store`. The user token page exposes the same three scope choices. Organization owners and admins manage organization tokens at `/orgs/{slug}/tokens`; the page supports `global`, `read-write`, and `read` scopes and Never, 7-day, 1-month, 6-month, 1-year, or custom-date expiry. `POST {api_base_path}/orgs/{slug}/tokens/{token_id}/rotate` and its no-JavaScript browser form rotate an owned token and disclose the replacement once; other organizations' token IDs return `404`.

When an account has `must_change_password` set or its password expires under the configured maximum age, login restricts every session and bearer token for that account; other API routes return `403 PASSWORD_CHANGE_REQUIRED`. The browser receives a restricted session and the form at `/server/auth/password/change-required`; its `GET` and `POST` require that session, and the POST uses CSRF protection. API login returns a restricted 24-hour `login` bearer token and `must_change_password: true`, without a browser session cookie. That token can call only `POST {api_base_path}/server/auth/password/change-required` and logout while the restriction is active. Submit `{ "new_password": "…" }` to the API route without a CSRF token. Both flows enforce current password policy and history, update the password hash and timestamp, and clear the account restriction. The browser receives a rotated session cookie; the API keeps the same bearer token valid, with no new credential returned. A browser session cookie is `base64url(payload).base64url(signature)`, where the payload binds the account type to its opaque session ID and the signature is `HMAC-SHA256(cookie_signing_key, "v1." + payload)`. The key rotates every 90 days; the previous key validates existing cookies for seven days, and unsigned cookies are rejected.

## Public endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/autodiscover` | API version, public origins, exposed overlay addresses, and verified CLI releases |
| GET | `/server/healthz` | Health page with HTML, JSON, or text negotiation |
| GET | `/healthz` | Same handler when `healthz.root_alias` is true |
| GET | `/api/healthz` | Unversioned JSON health endpoint |
| GET | `{api_base_path}/server/healthz` | Versioned JSON health endpoint |
| GET | `{api_base_path}/server/healthz.txt` | Versioned health endpoint that always returns plain text |
| GET | `/api/swagger`, `{api_base_path}/server/swagger` | OpenAPI JSON |
| GET, POST | `/api/graphql`, `{api_base_path}/server/graphql` | Public-data GraphQL queries only; authenticated reads and writes use REST |
| GET | `{api_base_path}/urls/{code}` | Public link information |
| GET | `{api_base_path}/urls/{code}/stats` | Public link statistics where enabled |
| GET | `{api_base_path}/qr/{code}` | QR code in a supported image/document format |
| GET | `/server/about`, `/server/help`, `/server/privacy`, `/server/terms` | Public information pages |
| GET | `/.well-known/security.txt` | Security contact and disclosure information |
| GET | `{api_base_path}/server/security` | Public security overview with configured contacts, expiry, disclosure/report URLs, and PGP key availability, URL, and fingerprint |
| GET | `/.well-known/change-password` | Password-change destination |
| GET | `/.well-known/acme-challenge/{token}` | Active ACME HTTP-01 challenge response |

Health routes return the bare health object, without the standard `ok`/`data` envelope. `/server/healthz` and the optional `/healthz` alias return HTML by default, JSON for an explicit `Accept: application/json`, and text for an explicit `Accept: text/plain` or a detected non-interactive HTTP tool. A missing User-Agent is not classified as an HTTP tool. API health routes return JSON by default, plain text for detected HTTP tools, and honor explicit JSON or text preferences; a `.txt` API path always returns text. Component checks and database-backed counters come from the health snapshot refreshed by the built-in scheduler every 30 seconds; requests do not run those checks themselves. The HTML page always has a manual Refresh link; JavaScript adds a pausable 30-second refresh and starts it paused when reduced motion is preferred. Restart state is read at request time: when a configuration change requires a restart, every format includes `pending_restart: true` and `restart_reason` with the changed setting names. `restart_required` returns HTTP 200, and a degraded or unhealthy component status keeps its higher precedence. When `status` is `degraded` because operator credentials are unavailable, JSON includes `degraded_reasons` (`server_token_invalid` or `secrets_unreadable`), and text includes the same field immediately after `status`; the HTML page lists localized descriptions below the status. The field is omitted for other statuses and when neither credential reason applies.

When clustering is enabled, `cluster.status` is `connected` only after this node's heartbeat write succeeds and its recorded heartbeat is less than 90 seconds old, with every peer healthy. It is `degraded` when a peer is degraded or offline, and `disconnected` when the shared database is unavailable or this node's heartbeat write fails.

The short-link redirect itself is `GET /{code}`. A link may require a password or may be private, expired, or restricted; the handler applies those link settings before redirecting.

`GET {api_base_path}/server/security` returns the current public reporting channels and PGP key metadata. The PGP key is available exactly while the keypair exists; its URL is `null` when no safe request origin resolves. Generated policy, acknowledgment, and report URLs are also `null` without a safe origin, `contact_form` is omitted, and `report_url` is omitted when the contact page is disabled.

## Internal metrics services

Metrics endpoints are internal operational routes and are intentionally excluded from OpenAPI. `GET /server/metrics` and `/server/metrics/prometheus` return Prometheus exposition; `/server/metrics/grafana` returns an importable dashboard; and `/server/metrics/loki` returns only the read-only delivery snapshot: `enabled`, `state`, `queue_depth`, `last_success_at`, and `last_failure_code`. The status handler performs no network probe and never returns log lines, endpoint URLs, tenant IDs, credentials, or raw errors. The same handlers are available under `{api_base_path}/server/metrics[/{service}]`, `/api/metrics[/{service}]`, and the enabled root alias `/metrics[/{service}]`. Each service requires its own bearer token from `secrets.yml`; query-string tokens are not accepted. Network firewall or proxy restrictions remain required.

The admin metrics settings API is separate from those internal routes: `GET {api_base_path}/server/{admin_path}/metrics` returns the current settings and only presence flags for secrets. `PATCH` accepts partial updates to the metrics switches and the remote Loki `enabled`, `url`, `tenant`, `environment`, and `debug` settings. `prometheus_token`, `grafana_token`, and `loki_token` rotate the three per-service scrape tokens; the response never returns token values. Write-only `loki_push_token`, `loki_username`, and `loki_password` values are stored in `secrets.yml`; `xxxxx` keeps an existing value and an empty value removes it. Configure either a bearer token or both Basic-auth fields. The URL must end in `/loki/api/v1/push`; an invalid setting returns `400 VALIDATION_FAILED`. Saving schedules a server restart.

## Authentication endpoints

| Method | Path | Access |
|---|---|---|
| POST | `{api_base_path}/server/auth/login` | Public, rate limited |
| POST | `{api_base_path}/server/auth/password/change-required` | Restricted web session cookie or login-scoped Bearer token; accepts `new_password` and returns `{ "changed": true }`. A cookie session is rotated; a Bearer token remains valid in place and no replacement credential is returned |
| POST | `{api_base_path}/server/auth/register` | Public in `user.registration.mode: open`; returns `403` in `private`, rate limited |
| POST | `{api_base_path}/server/auth/verify` | Public; consumes an email-verification token |
| GET/POST | `{api_base_path}/server/auth/invite/user/{token}` | Public; validate and accept a username-bound user invite in either registration mode |
| GET/POST | `{api_base_path}/server/auth/activate/{token}` | Public; validate and activate a direct-user invitation |
| POST | `{api_base_path}/server/auth/logout` | User or admin bearer token; revokes the current token |
| POST | `{api_base_path}/server/auth/refresh` | Web session cookie; atomically rotates its session ID and extends idle expiry, returning `{ "expires_at": "…" }`. Old IDs are immediately invalid; bearer calls return `400` and replayed cookies return `401` |
| POST | `{api_base_path}/server/auth/password/forgot` | Public, rate limited; accepts `{ "email": "…" }` |
| POST | `{api_base_path}/server/auth/username/forgot` | Public, rate limited; accepts `{ "email": "…" }`, always returns the same generic `202` response |
| GET | `{api_base_path}/server/auth/oidc/{provider}` | Public when the named OIDC provider is enabled; returns `redirect_url` and an opaque, short-lived `request_id` for the native client |
| POST | `{api_base_path}/server/auth/oidc/{provider}/callback` | Public when the named OIDC provider is enabled; polls or exchanges a completed browser login using `request_id` and optional one-time `code` |
| GET | `{api_base_path}/server/auth/ldap` | Public; lists enabled LDAP providers as `{ "providers": [{ "id", "display_name" }] }` |
| POST | `{api_base_path}/server/auth/ldap/{provider}` | Public, rate limited; accepts JSON `username` and `password`; mapped identities receive a bearer token or `202` MFA challenge, while a new identity requiring username confirmation receives `202` with `status: username_required`, a five-minute `request_id`, and a browser `redirect_url`; a missing configured immutable ID attribute returns `503 PROVIDER_CONFIGURATION_ERROR` |
| POST | `{api_base_path}/server/auth/ldap/{provider}/exchange` | Public when the named LDAP provider is enabled; accepts `request_id` and optional one-time `code`, returning `202 pending` until browser username confirmation completes, then the session token or MFA challenge |
| GET | `{api_base_path}/server/auth/invite/server/{token}` | Public; returns validity and UTC expiry without consuming the invite; invalid, expired, consumed, or revoked tokens share `404 INVALID_INVITE` |
| POST | `{api_base_path}/server/auth/invite/server/{token}` | Public; accepts `username`, `email`, and `password`; atomically consumes one use, creates the admin, and returns a masked email without issuing a token |
| POST | `{api_base_path}/server/auth/password/reset` | Public, rate limited; accepts the emailed `token` and `password`, with optional `confirm_password` |
| POST | `{api_base_path}/server/auth/passkey/challenge` | Public, rate limited; accepts `identifier` for primary passkey login or `partial_token` for second-factor login |
| POST | `{api_base_path}/server/auth/passkey/verify` | Public ceremony completion; requires `X-Partial-Token` and `X-Passkey-Challenge` headers |
| GET/POST | `/server/auth/password/forgot` | Public, rate limited |
| GET/POST | `/server/auth/username/forgot` | Public, rate limited; sends a username reminder only for a matching verified account |
| GET/POST | `/server/auth/password/reset/{token}` | Single-use reset token |
| GET/POST | `/server/auth/2fa` | Login challenge |
| POST | `/server/auth/recovery/use` | Recovery-key challenge on the 2FA page; GET answers 405 |
| GET/POST | `/server/auth/verify/{token}` | GET shows confirmation, CSRF-protected POST consumes the token |
| GET/POST | `/server/auth/invite/user/{token}` | Accept a username-bound user invite |
| GET/POST | `/server/auth/activate/{token}` | Set the password and consume the direct-user activation token |

The HTML login and passkey pages are under `/server/auth/`. PART 34 registration, verification, user-invite, and activation routes are part of this server. The public registration page exists only in `user.registration.mode: open`; private mode returns `404` for its GET and rejects registration POSTs, while direct-user activation and invite acceptance continue to work. `GET /server/auth/passkey` opens the passkey sign-in page. The browser login and this page accept username or email, request a server-held WebAuthn challenge, and finish with the existing shared login completion flow. A passkey can also satisfy the second-factor step after password login. The ordinary password form remains available without JavaScript.

The registration page requires username, email, password, and matching `confirm_password`. `POST {api_base_path}/server/auth/register` accepts only username, email, and password; the browser-only confirmation field is not part of the API request.

For native LDAP first login, open the returned `redirect_url` in the system browser. The server binds the five-minute transaction to an encrypted pre-auth browser cookie and redirects to the same username-confirmation page without the query string. No local account is created until the user confirms the username, and the LDAP password is never stored. LDAP accounts are keyed by the provider's configured immutable unique ID attribute, not by DN, username, or email; a missing value is a provider configuration error. The native client polls `POST {api_base_path}/server/auth/ldap/{provider}/exchange` with the `request_id`; an optional `code` is additional proof when available. A replayed, expired, mismatched, or wrong-provider transaction returns `400 INVALID_REQUEST` and ends the transaction. Existing mappings continue to complete directly through the credential POST.

For native passkey login, send `{ "identifier": "username-or-email" }` to the challenge endpoint. Its response contains `options`, `challenge_id`, and a one-use `partial_token`. Complete WebAuthn in the client, then send the assertion to the verify endpoint with those values in `X-Partial-Token` and `X-Passkey-Challenge`. The partial token is short-lived and single-use; the server stores only its SHA-256 digest. Unknown accounts and accounts without active passkeys return the same generic authentication failure.

Setup is first-run only and is described in [Installation](installation.md).

### Native OIDC sign-in

The native client calls the OIDC begin endpoint and opens its `redirect_url` in a system browser. The server keeps OAuth state, nonce, and the PKCE verifier in a short-lived transaction; the browser callback validates the provider response and completes any first-login username confirmation. The client polls the callback endpoint with `request_id`, receiving `202` while the browser flow is pending. On completion it receives the normal Bearer token response, or the standard `202` MFA challenge response. If a deep link supplies the one-time `code`, the client sends it with `request_id`; the code never replaces the request ID. Transactions expire after five minutes, and completed exchanges are one-use.

## Link API

| Method | Path | Access | Purpose |
|---|---|---|---|
| GET | `{api_base_path}/urls` | Bearer token | List links visible to the token owner |
| POST | `{api_base_path}/urls` | Bearer token | Create a link |
| PATCH | `{api_base_path}/urls/{code}` | Bearer token | Update an owned link |
| DELETE | `{api_base_path}/urls/{code}` | Bearer token | Delete an owned link |
| GET | `{api_base_path}/urls/{code}` | Public | Read public link details |
| GET | `{api_base_path}/urls/{code}/stats` | Public | Read permitted click statistics |
| GET | `{api_base_path}/qr/{code}` | Public | Generate QR image/document |
| GET/POST | `{api_base_path}/users/urls/export` and `/import` | User token | Export or import CSV/JSON links |

The server validates destinations, custom codes, ownership, expiration, passwords, visibility, and other configured restrictions. Consult the live OpenAPI document for request schemas and response fields.

CLI binary releases are provisioned by the operator under `{data_dir}/cli/` (or
the configured `cli.binary_download.dir`, saved to its current source file;
`server.yml` is used when only the default applies). The server publishes a
platform only after checking its binary against `sha256.txt`; downloads use
`GET {api_base_path}/cli/binaries/{filename}` and are public unless
`cli.binary_download.require_auth` is enabled.

## User API

API paths below are beneath `{api_base_path}/users`; authenticated operations require a user bearer token. `GET /{username}` is public and returns only fields permitted by the profile's visibility settings. The browser settings forms use the authenticated user session and work without JavaScript. Each settings resource returns one flat object; partial updates reject unknown fields with 400 and invalid values with 422. Account settings contain exactly `display_name`, `bio`, `location`, `website`, and `timezone`; an empty timezone is returned as `null`, and websites must use HTTPS. Appearance choices are stored in `user_preferences`. Notification choices apply only to supported optional events; required security events stay enabled and are not stored.

| Method | Path | Purpose |
|---|---|---|
| GET/PATCH | `/` | Read or update the current profile |
| GET/PATCH | `/settings` | Read or partially update account settings |
| GET/PATCH | `/settings/privacy` | Read or partially update profile visibility and privacy settings |
| GET/PATCH | `/settings/appearance` | Read or partially update theme, font size, motion, date, and time settings |
| GET | `/{username}` | Read a public profile; private profiles return 404 |
| GET/POST | `/tokens` | List token metadata or create a token (the plaintext is returned once) |
| GET/DELETE | `/tokens/{token_id}` | Read safe metadata for or revoke one of the current user's tokens |
| GET/PATCH | `/notifications/preferences` | Read or partially update supported optional notification preferences; required security events cannot be disabled |
| GET | `/consents` | Read latest essential, preferences, and analytics choices plus append-only history |
| PATCH | `/consents` | Append one or both optional category choices; the server supplies policy version and source |
| POST | `/consents/import` | Import the percent-encoded browser consent snapshot as the signed-in user's assertion |
| POST | `/reauthenticate/passkey/challenge` | Issue a five-minute, one-use passkey assertion challenge bound to this account and API credential; returns `challenge_id` and `public_key` options |
| POST | `/reauthenticate` | Verify the current password and, when enrolled, TOTP, a one-time recovery key, or a passkey assertion with its `challenge_id`; returns a credential-bound proof expiry |
| POST | `/data/export` | Consume a fresh reauthentication proof and queue or reuse a personal-data export; returns HTTP 202 with request ID and status URL |
| GET | `/data/export/{export_id}` | Download the signed-in user's ready, unexpired format-1 JSON export, including owned resource rows and passkey labels/timestamps; authentication credential material, tokens, other users' data, and audit contents are excluded |
| GET | `/data/requests/{request_id}` | Read the signed-in user's request state and timestamps |
| POST | `/data/delete` | Consume a fresh proof and explicit `{"confirm":true}` to queue deletion with a 24-hour cooling period; returns HTTP 202 with a one-time status capability for a new request, or HTTP 409 `ORG_OWNERSHIP_TRANSFER_REQUIRED` while the account owns an organization |
| POST | `/data/delete/{request_id}/cancel` | Consume a fresh proof and cancel the signed-in user's queued deletion; returns HTTP 204 |
| GET/POST/PATCH/DELETE | `/avatar` | Read avatar URLs, upload a raster image, select a validated HTTPS URL, or reset to Gravatar |
| GET | `/security` | Read security status |
| POST | `/security/2fa/start` | Confirm the current password and begin a 15-minute pending TOTP setup; returns the secret and base64 QR image |
| POST | `/security/2fa/verify` | Verify a six-digit code and return one-time recovery keys plus an acknowledgement ID without activating TOTP |
| GET | `/security/sessions` | List the current user's active sessions with `page` and `limit` pagination |
| DELETE | `/security/sessions/{session_id}` | Revoke one of the current user's sessions by its opaque `user_sessions.id` |
| POST | `/security/recovery-keys/ack` | Accept `{"acknowledgement_id":"…","acknowledged":true}` and activate only the credential bound to that one-use ID |
| GET | `/security/passkeys` | List the signed-in user's passkeys |
| POST | `/security/passkeys/registration/start` | Confirm the current password and begin a five-minute WebAuthn registration challenge |
| POST | `/security/passkeys/registration/complete` | Complete the challenge and return one-time recovery keys plus an acknowledgement ID |
| DELETE | `/security/passkeys/{passkey_id}` | Remove the signed-in user's passkey with `{"current_password":"…"}`; answers `204` on success and `404` when the passkey is not owned by the caller |
| GET/PATCH | `/notifications/preferences` | Read or update per-event notification preferences; required security events cannot be disabled |
| GET | `/notifications` | List the user's notification center entries and unread count |
| GET | `/notifications/ws` | Open an owner-scoped live notification WebSocket using the `usr_` bearer token |
| POST | `/notifications/{notification_id}/read` | Mark one owned notification as read |
| POST | `/notifications/read-all` | Mark all owned notifications as read |
| DELETE | `/notifications` | Clear the signed-in user's notification-center records; audit events remain in the audit log |
| GET | `/urls/export` | Export owned links |
| POST | `/urls/import` | Import links |

The session list uses the standard `{ "ok": true, "data": [...], "pagination": { "page", "limit", "total", "pages" } }` envelope. Each item contains exactly `session_id`, `created_at`, `last_seen_at`, `ip`, `user_agent`, `source`, and `current`; timestamps are RFC 3339 UTC, `source` is `local` or an `oidc:`, `saml:`, or `ldap:` provider value, and results are ordered by last activity descending. `limit` defaults to 250 and is capped at 250. API authentication uses a `usr_` bearer token, which is not a browser session row, so the current implementation reports `current: false` for these bearer-authenticated requests.
| POST | `/urls/{code}/federation` | Publish/unpublish an eligible owned public link with `{ "published": true|false }` |
| GET/POST | `/domains`, `/domains/{domain}/verify` | Add and verify custom domains |
| POST | `/domains/{domain}/subdomains` | Switch verified-subdomain coverage with `{"cover_subdomains":true|false}` |
| POST | `/domains/{domain}/web` | Switch web serving with `{"web_enabled":true|false}` |
| GET | `/domains/{domain}`, `/dns`, `/ssl` | Read domain, DNS, and SSL state |
| POST | `/domains/{domain}/ssl`, `/ssl/renew` | Configure or renew domain SSL |
| DELETE | `/domains/{domain}` | Remove a custom domain |

DNS setup responses include the last successfully discovered public IP addresses
as routing hints. The server refreshes those hints at startup and every 12 hours
using ordered plain-HTTP address services over IPv4 and IPv6; a failed refresh
keeps the previous values. If no external IPv6 service answers, a global IPv6
address from an active local interface is used. These hints do not verify domain
ownership; the owner must publish the separate verification TXT record.

The server-rendered account-security page uses the signed-in session for `POST /users/security/2fa/start` (current password), `POST /users/security/2fa/verify` (TOTP code), and `POST /users/security/recovery-keys/ack` (the one-time acknowledgement ID). TOTP remains pending until the acknowledgment form is submitted. Passkey registration uses `POST /users/security/passkeys/registration/start` and `/registration/complete`; WebAuthn requires JavaScript for the browser ceremony, and the page posts the result to the server using the signed-in session. Passkey revocation is a CSRF-protected no-JavaScript form at `POST /users/security/passkeys/{passkey_id}/revoke` and requires `current_password`. The passkey remains inactive until its one-time recovery-key acknowledgement is submitted. The shared acknowledgment endpoint activates only the credential bound to that ID.

The server-rendered `/users/consents` page shows the signed-in account's latest choices and append-only consent history; its CSRF-protected form works without JavaScript. The page-level history records the server-observed time and labels browser imports as user assertions, not verified proof of when consent was given. The `/users/data/export` page shows the signed-in user's request history and provides CSRF-protected forms to request export/deletion and cancel queued deletion; all core actions work without JavaScript. A new deletion request displays its status capability once and its request ID; after deletion, `/users/data/requests/{request_id}/status` accepts that capability in a CSRF-protected form and consumes it once. Ready exports are downloadable only by their requesting account. Format-1 JSON includes profile and account settings, consent history, uploaded avatar variants, owned links, daily aggregate click statistics, QR caches, organization memberships, user-owned custom-domain metadata, notifications, data-request history, non-secret session metadata, and the signed-in user’s billing records. Raw click events are omitted because they contain other visitors’ IP hashes, location, user-agent, and referrer data. Billing data includes billing profile/address and tax information, subscriptions and status history, invoices and line items, payment-method display metadata, payment and refund amounts and outcomes, tax records, usage, and billing notifications. Provider payment references, setup-session references, idempotency keys, credential material, and provider webhook payloads are excluded. The export also excludes password and token hashes, verification tokens, session identifiers, request subject mappings, SSL private material, and other authentication secrets. Downloads are rejected after seven days. The global `privacy_request_worker` processes queued exports and deletions every minute and retries transient job failures with persisted exponential backoff capped at 24 hours; the global `privacy_request_cleanup` removes expired export files and terminal metadata daily at 03:45. The server-rendered `/users/settings/privacy` form manages profile visibility through a CSRF-protected form that works without JavaScript. `/users/settings` manages display preferences and, when avatar uploads are enabled, the avatar through CSRF-protected forms; `/users/settings/appearance` provides no-JavaScript theme, font size, motion, date, and time controls. Organization owners and administrators can manage organization avatars from `/orgs/{slug}/settings`; their forms also work without JavaScript. A private profile is hidden from public profile views. Organization members see its basic fields only when `org_visibility` is enabled; otherwise they see the username and membership role.

Avatar uploads use `multipart/form-data` with a `file` field, accept PNG, JPEG, GIF, BMP, WEBP, and ICO raster images up to 2 MB, and are normalized to PNG derivatives at 256, 128, 64, and 32 pixels. SVG uploads are rejected. `PATCH /avatar` accepts `{"type":"gravatar"}` or `{"type":"upload"}` when an upload already exists; external avatar URLs are rejected. Gravatar uses the lowercase SHA-256 hash of the trimmed, lowercased email. Uploaded variants are served from `/uploads/avatars/` only when the user or organization profile is visible to the requester; public variants use an ETag and cache for at most five minutes, while private variants use `private, no-store`. On Tor requests, Gravatar is replaced with the built-in local avatar.

Browser account-security forms use the authenticated session: TOTP setup and verification post to `/users/security/2fa/start` and `/users/security/2fa/verify`, while TOTP and passkey recovery-key acknowledgments post the one-time ID to `/users/security/recovery-keys/ack`. Both browser and bearer flows activate only the credential bound to that ID. These browser routes are distinct from the bearer-authenticated API routes above.

## Organization API

All paths are beneath `{api_base_path}/orgs`. Mutations require a bearer token with appropriate organization membership and role. Public organizations expose their avatar URL anonymously; private organizations return 404 to non-members.

The server-rendered `/orgs/{slug}/members` page provides member management and a numeric user ID direct-add form. Its dedicated `/orgs/{slug}/members/invite` page creates a pending email invitation; an existing account becomes a member only after accepting the invitation. Invitation links are delivered by email and never shown in the browser or returned by the API. Both browser flows use CSRF-protected forms and work without JavaScript; only organization owners and admins can use the controls.

`POST /{slug}/invites` accepts `{"email":"person@example.com","role":"member","expires_at":null}`; `role` defaults to `member`, and expiry defaults to `server.orgs.invites.expiration_days` (`7`). Explicit expiry must be a future UTC RFC3339 timestamp no more than 30 days away (the supported explicit durations are 1, 7, 14, or 30 days). Only an organization owner may issue an admin invitation. A successful response returns the invitation ID, normalized email, role, expiry timestamp, `status: "pending"`, and `delivery: "sent"`; it never returns the raw token or acceptance URL. If synchronous email delivery fails, no invitation is persisted and the API returns `503 INVITE_DELIVERY_UNAVAILABLE`. The emailed link opens `GET /orgs/invite/accept/{token}`, which validates the invitation and renders a confirmation page without consuming the token; a CSRF-protected `POST` to the same path atomically consumes it and creates membership. The authenticated account's verified email must match. Mismatch returns generic `403 INVITE_EMAIL_MISMATCH`; invalid, expired, revoked, or consumed tokens return the same generic `404`. Invalid email, role, or expiry returns `400`, duplicate pending invites return `409`, and an admin attempting to grant admin returns `403`.

Organization owners and admins can view `/api/v1/orgs/{slug}/email` and submit a new address with `PUT` and `{"email":"…"}`. The read response includes `email`, `verified`, and `pending_email`; a successful change request sends a 48-hour one-time verification link and returns `202 { "status": "pending_verification" }`. The existing address remains active until verification. The no-JavaScript `/orgs/{slug}/email` form uses CSRF protection, and the verification link uses a non-consuming `GET` confirmation followed by a CSRF-protected `POST`. Invalid or expired links return a generic `404`. SMTP delivery failures return `503` and the API does not claim the change was accepted. The `org.email_changed` audit event is written after successful verification. Organization notification preferences are available to owners and admins at `/api/v1/orgs/{slug}/email/preferences`; `GET` returns the saved preferences, while `PUT` requires all seven boolean fields and rejects unknown fields, including `security_alerts`. The server-rendered email page uses a CSRF-protected save form, treats omitted checkboxes as false, and keeps security alerts locked on.

`GET /api/v1/orgs/{slug}/settings` returns `general`, `members`, and `your_permissions`. `members` includes the persisted `default_role`, `require_2fa`, `allow_invites`, and current `member_count`. `PATCH /api/v1/orgs/{slug}/settings` accepts the profile fields plus optional `default_role` (`member` or `admin`) and `require_2fa` (boolean). Server defaults initialize preferences for new organizations; existing organizations initialize preferences on first read.

`POST /invite/accept/{token}` is the authenticated API acceptance path. It applies the same verified-email check and atomic invite consumption as the browser form, returning `200` with `{"org":{"slug":"…","name":"…"},"role":"member","joined_at":"…"}`; an already-member account receives `409 ALREADY_MEMBER`. Organization owners and admins can list active member sessions with `GET /{slug}/security/sessions?page=1&per_page=25`; the standard list response uses `data` for the session array and `pagination` with `page`, `per_page`, `total`, and `total_pages`. Each session includes its opaque ID, user ID, username, creation and last-seen timestamps, IP, and user agent. `DELETE /{slug}/security/sessions/{session_id}` ends one active member session and returns `204`; an organization admin cannot end the owner's session.

`/orgs/{slug}/security/sessions` is the no-JavaScript owner/admin page for the same paginated session data. It shows opaque revocation handles rather than session cookie values and provides per-row CSRF-protected POST revoke forms; the action redirects back to the page. The API DELETE route is the bearer-client equivalent.

`/orgs/{slug}/security` is the owner/admin security index linking to the active-session and audit pages. `/orgs/{slug}/security/audit/export` renders the filtered audit export form; it submits to the same path with CSRF protection and downloads the selected JSON, CSV, or PDF export.

| Method | Path | Purpose |
|---|---|---|
| GET/POST | `/` | List or create organizations |
| GET/PATCH/DELETE | `/{slug}` | Read, update, or delete an organization |
| GET/PATCH | `/{slug}/settings` | Read or update owner/admin settings |
| GET/POST/PATCH/DELETE | `/{slug}/avatar` | Read an organization's avatar, upload a raster image, set a validated HTTPS URL, or reset to Gravatar |
| GET | `/{slug}/members` | List members |
| GET/POST/DELETE | `/{slug}/invites`, `/{slug}/invites/{inviteID}` | Manage invitations |
| GET/POST | `/{slug}/tokens` | List or create organization tokens |
| GET/DELETE | `/{slug}/tokens/{tokenID}` | Read token metadata or revoke a token |
| GET | `/{slug}/security/sessions` | List active member session metadata (owner/admin) |
| DELETE | `/{slug}/security/sessions/{session_id}` | End one member session; an admin cannot end the owner's session |
| POST | `/invite/accept/{token}` | Accept an invitation for the signed-in account with a verified matching email |
| POST | `/{slug}/transfer` | Transfer ownership |
| GET/POST | `/{slug}/domains` | List or add organization domains |
| POST | `/{slug}/domains/{domain}/subdomains` | Switch verified-subdomain coverage with `{"cover_subdomains":true|false}` |
| POST | `/{slug}/domains/{domain}/web` | Switch web serving with `{"web_enabled":true|false}` |
| GET | `/{slug}/domains/{domain}` and `/dns`, `/ssl` | Read domain state |
| POST | `/{slug}/domains/{domain}/verify`, `/ssl`, `/ssl/renew` | Verify or configure SSL |
| DELETE | `/{slug}/domains/{domain}` | Remove a domain |

## Billing API

Customer billing routes are beneath `{api_base_path}/billing` and require a
user bearer token. The account ID is checked against the authenticated user's
account; supplying another account's ID does not grant access. Provider
webhooks are posted to `{api_base_path}/billing/webhooks/{provider}` and use
provider signature validation and event deduplication instead of a user token.

| Method | Path | Purpose |
|---|---|---|
| GET, POST | `/accounts` | Read or create the current user's billing account |
| GET, PATCH | `/accounts/{account_id}` | Read or update an owned billing account |
| GET, POST | `/accounts/{account_id}/subscriptions` | List or create subscriptions |
| GET | `/accounts/{account_id}/usage` | Read usage aggregates |
| GET | `/accounts/{account_id}/invoices` | List invoices |
| GET, POST | `/accounts/{account_id}/payment-methods` | List payment methods or save a provider token reference |
| POST | `/accounts/{account_id}/payment-method-setups` | Create a payment-method setup session |
| GET | `/accounts/{account_id}/export` | Export owned account data |
| GET | `/invoices/{invoice_id}` | Read an owned invoice |
| GET | `/invoices/{invoice_id}/export` | Export an owned invoice |
| DELETE | `/payment-methods/{method_id}` | Remove an owned payment method |
| GET, PATCH, DELETE | `/subscriptions/{subscription_id}` | Read, change, or cancel an owned subscription |
| POST | `/subscriptions/{subscription_id}/cancel`, `/resume` | Cancel or resume an owned subscription |

Server-admin billing routes are beneath
`{api_base_path}/server/{admin_path}/billing` and require an `adm_` bearer
token. They manage plans, providers, invoices and payments, tax rates and
verification, accounts, credit notes, reports, unknown payment attempts, and
the billing audit log. See [Billing](billing.md) for provider behavior and
account ownership rules.

## Admin API

`GET /users/invites` and `GET /users/invites/{id}` return user-invitation records with `status` set to `active`, `used`, `expired`, or `revoked`. The list includes the full history; the browser management page offers revocation only for active invitations.

Administrative paths are beneath `{api_base_path}/server/{admin_path}`. First-run `/setup/*` endpoints require the one-time setup token as an `Authorization: Bearer` credential on every API request and do not create a setup session; setup browser forms carry the token in a hidden field after the initial token-entry POST. After setup, administrative endpoints require an `adm_` token. `{admin_path}` is configured locally and is deliberately not disclosed by autodiscovery. `POST /users` creates a passwordless pending account with built-in regular-user role `admin`, `moderator`, or `user` (default `user`; none grants Server Admin access) and a single-use activation token that expires after exactly 24 hours (fixed, not configurable); it returns the one-time activation URL only when synchronous SMTP delivery is unavailable or fails; the URL uses `server.public_origin` or the first valid `DOMAIN` with the scheme resolved by PART 8, never the request `Host`. Without either configured origin it returns `503 PUBLIC_ORIGIN_REQUIRED` before creating the account or activation token. Duplicate usernames or emails return `409`. Browser activation uses `GET` and `POST /server/auth/activate/{token}`; bearer API activation uses `GET` and `POST /api/{api_version}/server/auth/activate/{token}`. Both validate without consuming on GET, then atomically set the password and consume the token. Other users are moderated under `/moderation/users/{id}`. `GET` reads masked details; `PATCH` is not supported. `POST /moderation/users/{id}/disable` and `/enable` control access. Bodyless `POST /moderation/users/{id}/sessions/revoke` ends all active sessions and returns the count in the standard success envelope. `PUT /moderation/users/{id}/role` assigns an existing role using `{ "role": "name" }`; both actions append audit events. `DELETE /moderation/users/{id}` requires `{ "confirm": true, "username": "…", "reason": "…" }`, with an exact username and a 10–500 character reason. If the account owns an organization, it returns `409 ORG_OWNERSHIP_TRANSFER_REQUIRED` with the owned slugs and leaves the account unchanged. Otherwise it immediately disables login and revokes sessions and tokens, returns `202` with `status: deleted` and a `purge_after` timestamp 30 days later, then the daily privacy cleanup purges account-owned data under the normal retention rules. The owner can transfer ownership and the moderator can retry the delete. User-invite listing, creation, detail, and revocation use `GET`/`POST /users/invites`, `GET /users/invites/{id}`, and `DELETE /users/invites/{id}`. Invite creation accepts an admin-selected username, `role` (optional regular-user role, default `user`), and `expires_at` (RFC3339 or `null`, at most seven days ahead). Omitted or `null` expiry defaults to seven days. Creation binds the one-use code to that username and role and returns `{ "id", "code", "username", "role", "expires_at", "max_uses": 1 }` with `Cache-Control: no-store`. Server Admin invites do not inherit the regular-user invite expiry; their `expires_at` is optional, and an omitted or null value means no expiry. The API also includes server settings, branding, public page content (`GET /pages`, `GET`/`PATCH /pages/{about,privacy,help,terms}`, `GET`/`PATCH /pages/contact`, and `GET`/`PATCH /footer`), help content, info, and maintenance; scheduler tasks and history; custom-domain moderation; and OIDC, LDAP, and SAML provider management. The OpenAPI document lists the exact method, schema, and permissions for each endpoint.

Scheduler tasks are listed and edited beneath `/server/{admin_path}/scheduler`. `PATCH /api/{api_version}/server/{admin_path}/scheduler/{id}` accepts `schedule`; invalid schedules return `422`. Enable and disable use separate `/scheduler/{id}/enable` and `/scheduler/{id}/disable` actions. Schedule changes are persisted and restored at startup. The browser page posts a schedule through `/server/{admin_path}/scheduler/{id}` and works without JavaScript.

Network administration uses `GET` and `PATCH {api_base_path}/server/{admin_path}/network`. The response reports HTTP/HTTPS listeners, TLS state, trusted proxies (`additional` and `client_ip_header`), and Tor/I2P status. PATCH accepts `address` and `port` strings and a `trusted_proxies` object. Its optional `additional` array replaces the complete proxy list and accepts at most 256 IP or CIDR entries; each entry is normalized. Its optional `client_ip_header` accepts `auto` or an HTTP token header name up to 64 characters. Omitted object fields remain unchanged. Invalid entries and unknown fields are rejected. Listener address or port changes return `restart_required: true`; trusted-proxy changes take effect immediately. The session-authenticated browser form is `POST /server/{admin_path}/network`, uses a newline-separated `proxy.trusted` textarea and a `proxy.ip_header` field, and redirects back to the network page after saving. File configuration accepts the same IP and CIDR entries as the admin form and API; DNS names are invalid.

SAML browser sign-in starts at `GET /server/auth/saml/{provider}` and receives the IdP response at `POST /server/auth/saml/{provider}/acs`. With SLO enabled, browser logout starts at `GET /server/auth/saml/{provider}/slo`; signed IdP logout messages and the SP-initiated response use `GET` or `POST /server/auth/saml/{provider}/slo/callback`. The flow binds `RelayState` to a short-lived server transaction, validates the signed assertion and consumes its replay ID before resolving the external account. Public SP metadata is available as XML at `GET {api_base_path}/server/auth/saml/{provider}/metadata` when the provider is enabled. Native clients call `GET {api_base_path}/server/auth/saml/{provider}` for `{ redirect_url, request_id }`, open the URL in a browser, then poll `POST {api_base_path}/server/auth/saml/{provider}/exchange` with `{ request_id }` and the optional one-time deep-link `code`; responses are `202` while pending, `200` on completion, and `410` after expiry. `POST {api_base_path}/server/auth/saml/{provider}/slo` requires the SAML bearer token, revokes it locally, and returns `{ redirect_url }` when SLO is enabled so the client can open the IdP logout flow. Administrators can download metadata from `GET /server/{admin_path}/security/auth/saml/{provider}/metadata` or `GET {api_base_path}/server/{admin_path}/security/auth/saml/providers/{provider}/metadata`. Certificate management uses `POST /server/{admin_path}/security/auth/saml/{provider}/certificate` and `POST {api_base_path}/server/{admin_path}/security/auth/saml/providers/{provider}/certificate`; both accept `multipart/form-data` with `mode=generate` or `mode=upload`, and upload mode requires certificate and private-key files. The API returns the certificate fingerprint and expiry, never the private key.

Contact recipients and webhook URLs use `GET` and `PATCH {api_base_path}/server/{admin_path}/contact`. The JSON object uses the canonical dotted keys (`contact.admin.email`, each role's `contact.{role}.webhooks.{transport}`, `contact.postmaster.email`, and `contact.dpo.*`); unknown keys and invalid values return `422`. Webhook URLs and signing secrets are kept in `secrets.yml`; signing secrets are never included. `POST {api_base_path}/server/{admin_path}/contact/test` accepts `{ "role": "admin|security|abuse|general" }` and queues a sample notification through the selected role's configured destinations. The browser page is session-authenticated and saves through a CSRF-protected form.

The server-wide notification policy uses `GET` and `PATCH {api_base_path}/server/{admin_path}/notifications`. It returns and accepts the complete `email_events` map and `disk_low_threshold` (0–100; zero disables disk warnings). Unknown, missing, or invalid fields are rejected; updates persist to the canonical `notify.email.events` and `notify.disk_low.threshold` keys and take effect immediately. The browser page remains session-authenticated and saves through a CSRF-protected form.

The admin privacy policy uses `GET` and `PATCH {api_base_path}/server/{admin_path}/privacy`. The JSON policy mirrors the editable data-sharing, consent, cookie, retention, and third-party service sections of the HTML page. Unsafe policy URLs and invalid values are rejected; the authenticated browser form remains CSRF-protected and works without JavaScript.

Security reports use `GET {api_base_path}/server/{admin_path}/security/reports?status=&page=1&per_page=25` (page size 1–100), `GET .../security/reports/{tracking_id}`, and `PATCH` to the detail path. List responses contain summary metadata only; the detail response decrypts the report body and records `security.report_viewed`. PATCH accepts any subset of `status`, `severity`, `researcher_comment`, `disclosure_date`, and `cve_id`; status cannot move backward and CVE identifiers must match `CVE-YYYY-N` followed by at least four digits. A newly assigned CVE triggers a minimal researcher notice without report content.

Organization moderation is available when `server.orgs.enabled` is true. `GET /moderation/orgs` accepts an opaque `cursor`, `limit` from 1 to 100, `status` (`active`, `disabled`, or `deleted`), and case-insensitive prefix `q`; it returns `items` and `next_cursor` without member email or private profile data. `GET /moderation/orgs/{slug}` returns aggregate organization details and member count. `POST /moderation/orgs` is available unless creation mode is `disabled`; it accepts `{ "slug", "name", "owner" }`, where `owner` is an active regular-user username, and returns `201` with the organization. Unknown owners return `404`, duplicate slugs `409`, and invalid values `422`. `POST /moderation/orgs/{slug}/disable` and `/enable` accept an empty body, are idempotent, and return `{ "slug": "…", "status": "disabled|active" }`. `DELETE /moderation/orgs/{slug}` requires `{ "confirm": true, "slug": "{confirm}", "reason": "…" }` with a 10–500 character reason; it returns `202` with `{ "slug": "…", "status": "deleted", "purge_after": "RFC3339 UTC" }`. Disabled organizations deny member access; deleted organizations are purged after 30 days, while organization audit rows retain the slug snapshot.

When organization creation mode is `invite`, `GET /moderation/orgs/invites` lists code metadata and status without returning a code. `POST` to the same path accepts optional `label` (1–80 characters) and `expires_in_days` (1–30, default 7); it returns `201` with `{ "id", "code", "label", "expires_at" }` and `Cache-Control: no-store`. Creation codes use the `ocr_` prefix, are single-use, and only their SHA-256 hashes are stored. The browser action returns `303`; the next page load reveals the code once from an encrypted, owner-bound delivery record. `DELETE /moderation/orgs/invites/{invite_id}` revokes a code and returns the standard success envelope.

The federation administration API `DELETE /federation/imported` requires `{ "confirm": "all imported announcements" }`; an absent, different, malformed, or extra-field body returns `422` without purging. On success, it returns the number of removed records. The paired CSRF-protected `/server/{admin_path}/federation/imported/purge` browser form requires the same exact typed phrase and redirects back to the federation page only after the purge succeeds.

Backup encryption passwords are web-only. `POST /server/{admin_path}/backup/password/remove` accepts `current_password`, reauthenticates the administrator, removes the stored password, and disables scheduled-backup encryption. It returns `409 COMPLIANCE_REQUIRES_ENCRYPTION` while compliance mode is enabled; neither password route returns secret material.

Server SSL administration uses `GET` and `PATCH /ssl`, `POST /ssl/renew`, and `GET`/`PATCH /ssl/dns-credentials`. The settings response exposes `enabled` (`auto`, `true`, or `false`), `letsencrypt.enabled`, `email`, `challenge`, `letsencrypt.dns.provider`, domains, certificate source/expiry, and nullable renewal status; private keys, PEM, and DNS credentials are never returned. DNS credential status lists configured variable names and common-provider prefill names with `set` flags, never values. The write-only credential PATCH requires `current_password`; omitted names are unchanged, `null` removes one, and `clear: true` removes all. Values are encrypted in `secrets.yml`; provider-construction warnings return variable names only. PATCH accepts only writable SSL fields and persists a validated merged configuration atomically. A TLS-listener toggle returns `202` with `restart_required: true`; other changes return `200`. Renewal is limited to app-managed certificates and is bounded to 60 seconds; system/local certificates return `409`, success returns the expiry, and sanitized ACME failures return `502`.

Server update administration uses `GET` and `PATCH /updates` plus `POST /updates/check`, `/updates/apply`, and `/updates/dismiss`. Settings are nested under `update`; the minimum client versions must match the active channel format. Check returns the running/latest versions and availability, and a successful check updates the shared persisted result read by the server CLI's `--status`. Apply stages and restarts only when system privileges are present; otherwise it returns `409 NOT_ELEVATED` and the manual command. Dismissal is per admin and per version.

Compliance breach PATCH accepts any subset of `status`, `containment`, `root_cause`, and `remediation`; investigation notes are limited to 4000 characters and remain editable until the breach is resolved. Authority report downloads at `/compliance/breaches/{breach_id}/report?authority={standard}&format=json|md` include stored investigation notes, aggregate notification counts, and an identity-redacted timeline.

Server Admin account lifecycle endpoints are `DELETE /admins/{username}`, `POST /admins/{username}/disable`, and `POST /admins/{username}/enable`. Delete accepts no body and cannot remove the primary admin. Disable and enable require a JSON `reason` between 10 and 500 characters and return `username`, `status`, `changed`, and `active_sessions_revoked`. Disabling revokes all sessions and API tokens; enabling does not restore those credentials. An admin cannot disable their own account, and the last active admin cannot be disabled. Missing accounts return `404`, invalid state changes return `409`, and invalid reasons return `422`.

`GET /status` returns the server version, start time, uptime, overall health, and stable database check status; it excludes raw errors and private configuration. `GET /stats` returns an aggregate sample with request totals/rate, active requests, goroutines, allocated memory, database connections, and capability-gated users, organizations, and resource counts. Both endpoints require an admin bearer token.

Cluster administration includes `GET /nodes`, which returns a `nodes` array with `id`, `display_name`, `public_url`, `hostname`, `version`, `commit_hash`, `status`, `joined_at`, `last_heartbeat`, and persisted `uptime_seconds`; private IP addresses are omitted and timestamps use RFC 3339. `GET /nodes/{node}` also returns persisted `uptime_seconds` and three objects from the latest heartbeat. `system` contains `status` (`healthy` or `degraded`), `cpu_percent`, `memory_used_bytes`, `memory_total_bytes`, `disk_used_bytes`, and `disk_total_bytes`; `database` contains `status` (`healthy`, `degraded`, or `unavailable`) and nullable `latency_ms`; `tor` contains `status` (`enabled`, `disabled`, or `unavailable`) and nullable public `onion_address`. Missing telemetry values are `null` and degrade their section; heartbeat data older than 90 seconds is stale, so all telemetry values are `null` and each section is degraded. The GET reads only stored heartbeat data and does not probe nodes. `GET /nodes/settings` returns this node's `{ "id", "display_name", "public_url" }`. `PATCH /nodes/settings` accepts `display_name` and `public_url`, and accepts `id` only before the first cluster join. IDs must be 1–63 lowercase ASCII letters, digits, and internal hyphens; display names are 1–80 characters. Public URLs must use HTTPS, a public DNS hostname, no path/query/fragment/userinfo, and pass a pinned-address health check. `POST /nodes/tokens` accepts a required RFC 1123 `hostname` and an optional 1–80 character `label`; it returns the one-time `token`, canonical hostname, label, and expiry. `POST /nodes/join` is authenticated by that token, accepts only `{ "token", "version", "hostname" }`, and uses the authentication rate limit; a version mismatch returns `409` without consuming it, and a hostname mismatch returns the same `401` as an invalid or used token. The joining node records its own ID in `used_by` in the same transaction as its node row. Bootstrap encrypted fields use a versioned AES-256-GCM envelope with fresh nonces and associated data bound to cluster ID, hostname, and field path. `POST /nodes/leave` removes only the current node and restarts it in standalone mode. `PUT /nodes/api-key` accepts `{ "key": "…", "confirm": "SET CLUSTER API KEY", "reason": "…" }`; keys must contain 64–512 printable ASCII characters and the reason must contain 10–500 characters. `DELETE /nodes/api-key` accepts `{ "confirm": "REMOVE CLUSTER API KEY", "reason": "…" }` with a 10–500 character reason. Only the SHA-256 hash is stored, neither response returns the secret, and both operations emit cluster audit events. The CSRF-protected Nodes page also provides matching `POST /server/{admin_path}/nodes/api-key` and `POST /server/{admin_path}/nodes/api-key/remove` forms; both require fresh authentication using the current session method, the account's second factor when enrolled, the exact typed confirmation, and a 10–500 character reason. `GET /cluster/identity` is available only to a caller authenticated by that cluster key and reports the current process `instance_id`, node ID, cluster ID or `null`, role, primary URL, and primary join URL. All admin node routes require an admin bearer token, except `/nodes/join` and `/cluster/identity`, which use their respective join token and cluster key. The matching list, add, settings, and detail pages are `/server/{admin_path}/nodes`, `/server/{admin_path}/nodes/add`, `/server/{admin_path}/nodes/settings`, and `/server/{admin_path}/nodes/{node}`. `GET /server/{admin_path}/nodes/remove` presents a no-JavaScript confirmation with the compromised-node warning and required secret-rotation steps; the CSRF-protected `POST` requires `confirm=LEAVE` and removes only the current node. On successful join, the node imports shared settings into its generated `server.d/cluster.yml` and current asset files into `{data_dir}/assets/` before requesting restart. Listener, SSL, and path settings remain node-local.

Web settings are available through `GET`/`PATCH /web`; robots.txt and security.txt settings use `GET`/`PATCH /web/robots` and `/web/security`, with read-only previews at `/web/robots/preview` and `/web/security/preview`. `GET`/`PATCH /web/well-known` lists supported entries and updates the security.txt contact/expiry values; `GET /web/well-known/preview/{name}` renders an implemented entry using the current request URL context. These routes require the same admin bearer token as the other server-admin APIs. The matching server-rendered pages are `/server/{admin_path}/web`, `/web/robots`, `/web/security`, and `/web/well-known`.

Custom-domain administration includes `GET /domains` and `GET /domains/{domain}`, `POST /domains/{domain}/suspend`, `/unsuspend`, and `/ssl/renew`, and `DELETE /domains/{domain}`. The server-rendered list and detail pages are `/server/{admin_path}/domains` and `/server/{admin_path}/domains/{domain}`. Suspend, unsuspend, and force-delete are CSRF-protected POST forms; force-delete requires `confirm` to exactly match the domain name.

Email templates are managed at `/server/{admin_path}/email/templates`. The API supports `GET /email/templates` and `GET /email/templates/{name}` to read defaults or custom overrides, `PUT /email/templates/{name}` to save an override, `POST /email/templates/{name}/preview` to render sample data, `POST /email/templates/{name}/test` to send a `[TEST]`-prefixed sample to the required `to` address (optional `subject` and `body` override the saved content), and `POST /email/templates/{name}/reset` to remove an override. A successful test returns `sent_to`, `template`, and the prefixed `subject`; test attempts are audited with the recipient masked in the audit record. Canonical defaults include separate `user_welcome` and `admin_welcome` resources, `recovery_key_used`, `recovery_keys_low`, `maintenance_entered`, `self_healing_exhausted`, and `maintenance_recovered`. Maintenance entry and self-healing exhaustion notices go only to `contact.admin.email` without requiring a database. Custom templates are stored under `{config_dir}/template/email/`; embedded defaults remain available when no override exists. Saving validates variables and account-email requirements. Sending a test requires working SMTP.

`GET /email` returns nested `smtp` and `from` settings plus computed `available` and `password_configured` flags; it never returns the SMTP password. `PATCH /email` accepts partial `smtp` (`host`, `port`, `user`, `tls.mode`, `password`) and `from` (`name`, `address`) objects. Empty or omitted passwords preserve the stored secret, a non-empty password replaces it, and `null` clears it. Unknown fields and invalid values return `422` without applying settings; malformed JSON returns `400`. Errors use `{ "ok": false, "error": "CODE", "message": "…", "details": null }`. SMTP credentials are stored only in `secrets.yml` at `notify.email.smtp.password`.

`POST /email/test` accepts an optional `{ "recipient": "…" }`; without one it uses the authenticated administrator's notification email, then primary email. If neither exists it returns `422 RECIPIENT_REQUIRED`. Success returns `202` with `{ "queued": true, "recipient": "masked" }`; delivery failures return `502 EMAIL_DELIVERY_FAILED` with a sanitized message. Responses never expose server credentials or SMTP response text.

Log APIs include `GET /logs` (available files), `GET /logs/{type}` (newest-first bounded entries; `limit` defaults to 100 and is capped at 500, `cursor` is an opaque next-page cursor, `q` is a case-insensitive literal substring over the rendered message and structured non-secret fields, and optional UTC RFC 3339 `since`/`until` filters use inclusive lower and exclusive upper bounds; its standard response envelope contains `data.entries` and `data.next_cursor`), `GET /logs/{type}/download`, and `DELETE /logs/{type}` (truncate). `GET /logs/settings` returns the nested log-format and syslog configuration with allowed formats; `PATCH /logs/settings` accepts a partial `{ "log": { ... } }` update, rejects unknown or invalid keys with 422, writes `config.updated`, and applies the configuration by hot reload. `POST /logs/test-format` accepts `kind`, `type`, and optional `custom`, and returns one fixed sample without writing to a log or contacting syslog. `GET /logs/{type}/export` accepts `format=json|text` (or `cef` for a CEF security log), UTC RFC 3339 `since` and `until`, a case-sensitive raw-line substring `q`, and `limit` up to 100,000. When more lines match than the limit, it exports the newest matching entries in timestamp order and returns `X-Export-Truncated: true`. Exports preserve stored lines, stream at most 100 MiB, use `application/x-ndjson` for JSON, and write `log.exported` with the filters and selected count. `GET /logs/security/fail2ban` generates both Fail2ban files; `?part=filter` or `?part=jail` downloads one file. It returns 409 unless the security log format is `fail2ban`; it never installs or changes system settings. The server-rendered log page clears a log with `POST /server/{admin_path}/logs/{type}/clear` and `confirm=CLEAR`. The audit log is append-only; both browser and API clear attempts return `403 FORBIDDEN`. The audit viewer at `/server/{admin_path}/logs/audit` supports filters and JSON/CSV export from the authoritative `audit.log` file.

Database administration uses `PUT /settings/database` with typed `driver`, `url`, `token`, `host`, `port`, `name`, `username`, `password`, and `sslmode` fields. It validates and saves the replacement connection settings, returns `{ "saved": true, "restart_required": true, "driver": "…" }`, and records `config.updated`; it does not switch the running database. Password and token values are write-only: omitted or empty values are unchanged, while `null` clears them. Credential-bearing URLs are kept in `secrets.yml` and never returned. `POST /settings/database/test` probes the submitted connection without saving or initializing schema; success is `{ "ok": true }`, while a failed probe returns 422 with a generic message.

Backup APIs support `GET` and `POST /backup`, `GET` and `DELETE /backup/{id}`, `GET /backup/{id}/download`, `POST /backup/test`, `GET` and `PATCH /backup/settings`, and `POST /backup/restore`. Every archive contains all `app_secrets` rows in `app_secrets.json`, including previous-key grace rows. Restore rejects archives missing the installation, cookie-signing, or CSRF secret; it replaces rows in SQLite and seeds only an empty remote `app_secrets` table. Deleting a full backup that is the base of a retained incremental returns `409 BACKUP_BASE_IN_USE` and records the dependent incremental names; delete the incremental first. Restore requires `backup_file` and exact `confirm: "RESTORE"`; encrypted archives also require the archive `password` and a separate `scheduled_backup_password`, which becomes the encrypted-at-rest password for future scheduled backups. It verifies the archive before entering maintenance mode, drains requests, stops scheduled writers, restores after the store closes, then requests a supervisor restart and returns `202`.

`POST /restart` requires `{ "confirm": "RESTART" }`, returns `202` with the standard success envelope `{ "ok": true, "data": { "restarting": true } }`, and requests a graceful restart after the response. A missing supervisor returns `409 NO_SUPERVISOR`; an invalid confirmation returns `422`.

### Blocklist management

Blocklist administration is available at
`{api_base_path}/server/{admin_path}/network/blocklists` and requires a
Server Admin. `GET` returns settings, aggregate rule counts, the rolling
24-hour blocked-request count, and source status. `PATCH` accepts partial
settings fields: `enabled`, `auto_update`, `action` (`reject` or `drop`),
`reject_message` (up to 512 UTF-8 bytes), and `log_blocked`.

Sources can be added with `POST /network/blocklists/sources` using
`{ "id", "type", "url", "format", "enabled" }`; `format` defaults to
`auto` and `enabled` defaults to `true`. `PATCH` and `DELETE`
`/network/blocklists/sources/{id}` update or remove an extra source; `id` is
immutable and a PATCH body that supplies it returns 422. Source objects use
`id` as their identifier in list and mutation responses; `last_updated` is
omitted until a source has a successful fetch. The
reserved built-in source cannot be modified or removed. Removing a source
stops scheduled fetches but keeps its last successfully parsed rules active
until a replacement or explicit cache expiry. Feed URLs must use
HTTPS and resolve only to public IP addresses. `POST /network/blocklists/update`
updates all enabled sources, while `POST /network/blocklists/update/{id}`
updates one source; both accept an optional `{ "force": true }`. The check and
statistics endpoints are `GET /network/blocklists/check/{ip}` and
`GET /network/blocklists/stats`. Write requests reject unknown JSON fields and
oversized bodies; update fetch failures are reported per source with a stable
`error_code` and a sanitized `message`.

### GeoIP policy

GeoIP policy is available at
`{api_base_path}/server/{admin_path}/network/geoip` and requires a Server
Admin bearer token. `GET` returns the six operator policy fields and metadata
for the four fixed MMDB sources. `PATCH` accepts any subset of
`deny_countries`, `allow_countries`, `unknown`, `tor`,
`content_restrictions`, and `presets`; unknown fields return `400`, and invalid
values return `422`. Country lists use uppercase ISO 3166-1 alpha-2 codes.
`allow_countries` takes precedence when both country lists are set. Presets
only store operator-authored lists and never apply automatically.

`POST /network/geoip/update` queues the built-in database refresh and returns
`202` with `{ "queued": true }`. GeoIP is always active and fails open when a
database is absent, stale, or unavailable; this does not bypass any other
security checks.

## Contact, preferences, and security reporting

Public server information APIs are beneath `{api_base_path}/server/`: `about`, `help`, `privacy`, `terms`, `preferences`, `preferences/sync`, `preferences/sync/import`, `security`, `security/policy`, and `security/thanks`. Privacy returns the dynamic policy in the `summary`, `cookies`, `data`, `tracking`, `retention`, `third_party`, and `content` fields; its built-in policy text uses the active request language, and `ccpa` is included only when data sales are enabled. Terms returns `{title, content, format}` with localized built-in Markdown defaults. `GET {api_base_path}/server/contact` returns the per-type field definition, CAPTCHA challenge, and form token; `POST` accepts only the fields defined for the selected report type and uses a CAPTCHA-protected submit step followed by a signed review and confirmation step. The browser form is at `/server/contact`. Security-report submission uses the rotating `security_id` shown by the security contact flow. See [Security](security.md) for the disclosure process and report encryption.

Browser Reporting API payloads are accepted anonymously at `POST {api_base_path}/server/reports/{type}` for `default`, `csp`, `nel`, `deprecation`, `intervention`, `crash`, and `error`. They share the configured report rate limit, sanitize and allow-list payload fields, and never echo report contents. Browser reports are operational logs, not security disclosure submissions; use the security contact flow above for coordinated vulnerability reports. Response headers publish the applicable modern and legacy Reporting API endpoints.

## Admin security and self-service

These routes are beneath `{api_base_path}/server/{admin_path}` and require an admin-scoped `adm_` bearer token. For browser sessions, the matching server-rendered routes use POST forms and CSRF protection.

Regular-user role definitions use `GET` and `POST /roles`, followed by `GET`, `PATCH`, and `DELETE /roles/{id}`. Listing and detail reads accept `read`, `read-write`, or `global` admin token scopes; create, update, and delete require `global`. Create accepts `{ "name": "content-editor", "permissions": ["read", "write"] }`; names normalize to lowercase slugs and permissions are limited to `read`, `write`, `delete`, and `moderate`. Deleting a custom role requires `{ "replacement_role_id": "…" }` and transactionally reassigns its users. Built-in role names cannot change and built-in roles cannot be deleted. Unknown permissions or role IDs return `422`; duplicate names return `409`. YAML role definitions seed `server_roles` once, and database edits persist across restarts. The matching no-JavaScript page is `/server/{admin_path}/roles`.

During first-run setup, `GET /setup` and every `POST /setup/*`, including TOTP setup, verification, and recovery-key acknowledgment, use the setup token as a Bearer credential. Setup does not create a separate session. Setup-scoped TOTP enrollment does not require the new admin password: verify accepts `{ "code": "…" }` and returns recovery keys plus a one-time acknowledgement ID; acknowledgment accepts `{ "acknowledgement_id": "…", "acknowledged": true }` and activates the pending credential.

Primary-admin recovery uses `POST /setup/verify` with the recovery token. Under the `restore` scope, verification audits `admin.restore_verified`, removes the marker, and completes without changing credentials. Under the `credentials` scope, verification keeps the marker and `POST /setup/recovery` accepts `{ "password": "…" }`; it returns `{ "token": "…" }` once, revokes the old `profile` token, and does not create a browser session. The recovery endpoint returns `409 SETUP_STEP_ORDER` unless a valid credentials-scope marker exists. The browser form additionally requires `confirm_password` and CSRF protection. Root starts this flow with `caslink --maintenance setup`; see [Admin recovery](admin.md#primary-admin-recovery).

## Federation

Federation is optional and disabled by default. When enabled, `GET /.well-known/caslink` advertises the protocol version, stable node/key ID, Ed25519 public key, and announcement feed URL. The feed is `GET {api_base_path}/federation/announcements?since={RFC3339}&until={RFC3339}&limit={1..100}&cursor={opaque}`. Every peer request must include `X-Caslink-Node-ID`, `X-Caslink-Key-ID`, `X-Caslink-Timestamp`, `X-Caslink-Nonce`, and `X-Caslink-Signature`; the request is signed over the method, request URI, timestamp, nonce, and SHA-256 body digest. Feed responses use the standard `ok/data/pagination` envelope. `data` contains `key_id`, `signature`, and `announcements`; `pagination` contains `limit`, `cursor`, and `has_more`. Imported public announcements can be browsed at `/server/federation`.

User link publication is available at `POST {api_base_path}/users/urls/{code}/federation` with a user bearer token and `{ "published": true }` or `{ "published": false }`. Only an owned, public, unexpired, non-password-protected link can be published. Admin peer management is at `{api_base_path}/server/{admin_path}/federation` (enable setting), `/federation/peers` (list/add/enable/disable/remove), and `POST /federation/peers/key` (explicit pinned-key rotation); it requires an admin bearer token. `DELETE /federation/imported` explicitly purges imported announcements while preserving peer and local publication records. Peer addition pins the supplied identity key. Review and verify the peer key out of band before adding or rotating it. The matching server-rendered page is `/server/{admin_path}/federation`.

| Method | Path | Purpose |
|---|---|---|
| GET/PATCH | `/security/settings` | Read or update the nested security settings resource: admin path, all endpoint rate limits, CORS/CSP/HSTS, account lockout, and IP-block policy |
| GET/PATCH | `/security/auth` | Read or update shared authentication policy and provider summaries |
| GET/PATCH | `/security/ratelimit` | Read or update the canonical `limit.*` policy; JSON nests settings under `limit`, PATCH accepts partial updates and rejects unknown fields |
| GET | `/security/locked-accounts` | List locked user and Server Admin accounts with `kind`, account `id`, and `locked_until` |
| DELETE | `/security/locked-accounts/{kind}/{id}` | Unlock an account by `kind` (`user` or `admin`) and account ID |
| GET/POST | `/security/blocked-ips` | List IP blocks or add a manual block |
| GET/DELETE | `/security/blocked-ips/{ip}` | Read or remove an IP block |
| DELETE | `/security/blocked-ips/expired` | Purge only expired, unreleased temporary blocks |
| GET/POST | `/security/allowlist` | List trusted IP/CIDR entries or add one with an optional description; YAML-seeded entries are listed as `config` and are read-only, while admin entries persist in the shared server-list table; addresses normalize to `/32` or `/128`, broad prefixes are rejected, and duplicate normalized entries return `409` |
| DELETE | `/security/allowlist/{id}` | Remove an admin-added entry by the unpadded base64url ID of its normalized CIDR; deleting a YAML-seeded entry returns `409` |
| GET | `/security/allowlist/check/{ip}` | Check an IP; an allowlisted response includes its matching CIDR and description, a non-match returns `{ "allowlisted": false }`, and invalid addresses return `422` |
| GET | `/security/tokens` | List only the authenticated administrator's token metadata; plaintext and other admins' records are never returned |
| DELETE | `/security/tokens/{id}` | Revoke one of the authenticated administrator's tokens; unknown and foreign IDs both return `404` |
| POST | `/security/tokens/{id}/rotate` | Replace an owned token while preserving name, scope, and expiry; plaintext is returned once |

Security settings `GET` returns `{ "ok": true, "data": { "settings": { ... } } }`, with all keys nested under `server`, `limit`, `security`, and `web`. `PATCH` accepts a partial nested object; for example, `{ "limit": { "read": { "requests": 240 } }, "web": { "hsts": { "max_age_seconds": 0 } } }`. Omitted settings remain unchanged. Duration fields use integer seconds in requests and responses and persist as duration strings where the configuration schema uses durations. The `limit.*.requests` counts must be integers from 1 to 1,000,000; `limit.*.window` values must be integers from 1 to 86,400 seconds; `web.hsts.max_age_seconds` accepts zero to disable HSTS. Unknown fields return `400`; malformed or out-of-range values return `422`. The dedicated `/security/ratelimit` resource reads and writes the same `limit.*` settings under `data.limit`.

Authentication settings use a separate `/security/auth` resource. Its `GET` returns the nested password policy, admin/user idle timeouts, activity-extension flag, MFA settings, and external-provider summaries (`name`, `display_name`, and `enabled`). `PATCH` accepts partial nested updates to those shared settings; password policy values are validated against supported ranges and active compliance requirements, session idle timeouts are integer seconds, and MFA methods are limited to `totp` and `passkey`. Provider credentials and provider records are managed through the individual provider routes and are never included in this response. When `security.mfa.enabled` or `user.auth.require_2fa` applies, an authenticated account without an enrolled factor allowed by the effective policy (verified TOTP or active passkey) receives `403 MFA_ENROLLMENT_REQUIRED` with its security-page URL; the security pages, enrollment, recovery-key acknowledgement, reauthentication, and logout routes remain available. A `GET` of those pages issues or refreshes the CSRF token; there is no separate CSRF-refresh route. Removing an account’s last factor while its requirement is active returns `409 MFA_REQUIRED`. For an account actor, enabling admin MFA or changing the allowed methods while admin MFA remains enabled requires an allowed factor on that administrator; otherwise the PATCH returns `409 OWN_2FA_REQUIRED`. The operator token can update MFA policy without an account factor and is not subject to account MFA.

IP-block deletion marks a block as released and retains its history. The
`GET /security/blocked-ips` response includes `released_at` when a block has
been manually released or has expired. The `security_cleanup` scheduler task
removes released or expired non-permanent history after 90 days; active and
permanent blocks are retained. The explicit expired-block
purge removes only unreleased temporary blocks whose expiry has passed.
| GET | `/compliance/standards` | List every supported compliance standard and its enabled state |
| PATCH | `/compliance/standards` | Set one standard with `{"standard":"gdpr","enabled":true}`; the update is persisted to the file that currently supplies the setting (or `server.yml` when only its default applies) and emits a change event only when the state changes |
| GET/POST | `/compliance/breaches` | List breach records or create a breach with RFC 3339 UTC timestamps, severity, type, summary, description, affected-data categories/count, detection method, and optional containment; creation returns `201` with an opaque ID and `detected` status |
| GET/PATCH | `/compliance/breaches/{breach_id}` | Read a breach and its timeline, or update its status/containment; status can move forward only, and unknown IDs return `404` |
| POST | `/compliance/breaches/{breach_id}/{action}` | Run `investigate`, `contain`, `notify`, or `resolve`; `notify` snapshots eligible users once per breach, sends the embedded compliance-aware notice, stores queued/sent/failed delivery state, and returns no recipient identities |
| GET | `/compliance/breaches/{breach_id}/affected` | Return affected-count/category estimates and queued/sent/failed notification totals without user identities |
| GET | `/compliance/breaches/{breach_id}/timeline` | Return the breach event timeline |
| GET | `/compliance/breaches/{breach_id}/report?authority={standard}&format=json\|md` | Download an authority-report draft as JSON (default) or Markdown. The authority must be enabled; the report contains aggregate counts only, redacts user identities, is audited, and is never submitted externally |
| GET | `/compliance/audit` | Read compliance audit events using `cursor`, `limit` (1–100), `event_type`, and RFC 3339 `from`/`to` filters; responses include actor, event, timestamp, source IP, and user-agent while omitting submitted event details |
| POST | `/admins/invite` | Create a Server Admin invite; `expires_at` is optional and may be a future RFC3339 UTC timestamp or `null`; an omitted or null expiry does not expire the invite. `max_uses` is 1–100, with explicit `0` for unlimited; returns `{id, url, expires_at, max_uses}` once with `Cache-Control: no-store` |
| GET | `/admins/invites` | List only the caller's invites with `id`, `status`, `use_count`, `max_uses`, `expires_at`, and `created_at`; never returns the URL or token hash |
| DELETE | `/admins/invites/{id}` | Revoke only the caller's invite; another administrator's invite returns `404` |
| GET | `/{admin_username}/profile/security` | Read the signed-in admin's TOTP, passkey, and recovery-key state |
| GET | `/{admin_username}/profile/security/sessions` | List the signed-in admin's active sessions with creation/last-seen timestamps, IP, user-agent, and a `current` flag |
| DELETE | `/{admin_username}/profile/security/sessions/{id}` | Revoke one of the admin's own sessions other than the current browser session; writes `admin.session_revoked` |
| POST | `/{admin_username}/profile/security/totp/recovery-keys` | Regenerate TOTP recovery keys after current-password and second-factor verification; returns the replacement keys once |
| POST | `/{admin_username}/profile/security/recovery-keys/ack` | Accept `{"acknowledgement_id":"…","acknowledged":true}` and activate only the bound pending TOTP or passkey credential |
| POST | `/{admin_username}/profile/password` | Change the signed-in admin's password; requires the current password and enabled MFA |
| GET/POST | `/{admin_username}/profile/token` | List masked tokens or rotate them; the new token is returned once |
| POST | `/{admin_username}/profile/security/totp/setup`, `/totp/verify`, `/totp/disable` | Stage TOTP, verify its code and return one-time recovery keys plus an acknowledgement ID, or disable TOTP |
| POST | `/{admin_username}/profile/security/passkey/setup`, `/passkey/register` | Enroll a passkey; registration returns one-time recovery keys plus an acknowledgement ID |
| PATCH | `/{admin_username}/profile/security/passkey/{passkey_id}` | Rename one of the signed-in admin's passkeys with `{"name":"…"}`; names must contain 1–80 characters |
| DELETE | `/{admin_username}/profile/security/passkey/{passkey_id}` | Remove one of the signed-in admin's passkeys |
| GET/PATCH | `/{admin_username}/preferences` | Read or update the signed-in admin's display preferences |
| GET | `/{admin_username}/notifications` | Read the signed-in admin's notifications; `?unread=true` filters to unread entries |
| GET | `/{admin_username}/notifications/ws` | Open an owner-scoped live notification WebSocket using the admin bearer token |
| POST | `/{admin_username}/notifications/{id}/read`, `/{admin_username}/notifications/read-all` | Mark one or all admin notifications as read |
| DELETE | `/{admin_username}/notifications` | Clear the signed-in admin's notification-center records; audit events remain in the audit log |
| GET/PATCH | `/{admin_username}/notifications/preferences` | Read or update admin notification preferences; security alerts remain enabled |

The browser create form is on `/server/{admin_path}/admins` and posts to `/server/{admin_path}/admins/invite`. This action is POST-only: a GET returns `405`, and a successful POST returns a no-store result page showing the invitation URL once. It does not redirect or create a delivery record. The bearer API route above instead returns the one-time URL in its JSON response. Both accept an optional future RFC 3339 expiry or no expiry, and `max_uses` from 1 to 100, with explicit `0` for unlimited.

The session list also appears on the no-JavaScript Admin security page. Its per-session POST form uses CSRF protection, accepts no fields, and redirects back to the security page after revocation.

The Admin browser passkey ceremony uses the CSRF-protected server routes `/server/{admin_path}/{admin_username}/profile/security/passkey/setup` and `/register`. Setup verifies the current password and returns creation options plus an opaque `challenge_id`; after the browser WebAuthn ceremony, the page posts `challenge_id`, the serialized credential JSON, and the passkey `name` as form fields. Registration returns one-time recovery keys and an acknowledgement ID. The bearer API routes remain separate and accept the corresponding JSON fields.

The browser notification WebSockets require the authenticated session and an
`Origin` matching the request origin. API WebSockets authenticate with the
corresponding bearer token. Connections send JSON text frames for notifications,
unread counts, and 25-second pings; clients send `read`, `read_all`, and `pong`
frames. Frames are limited to 64 KiB, each account may hold five connections,
and a connection without a pong for 60 seconds is closed. Browser notification
pages remain available without JavaScript and render the current notification
history on each page load. The browser reconnects the WebSocket with bounded
exponential backoff and does not poll the history route while disconnected.

The admin route's exact base is intentionally not exposed by autodiscovery. See [Admin Panel](admin.md) for the corresponding browser pages and [Security](security.md) for the authentication and reporting model.

## I2P administration

Authenticated server-admin clients can read and update I2P settings at `GET` and `PATCH {api_base_path}/server/{admin_path}/network/i2p`. The configurable fields are `enabled`, `binary`, and `sam_address`; an empty `sam_address` disables external SAM bridge use. `i2p.expose` is configuration-only and is neither returned nor editable through the admin API. Tunnel lengths, quantities, signature type, virtual port, and bootstrap timeout are fixed by the application and are not settings. `POST {api_base_path}/server/{admin_path}/network/i2p/validate` validates a candidate configuration without saving it and returns field-keyed translated messages. An invalid PATCH returns `422`. `POST {api_base_path}/server/{admin_path}/network/i2p/restart` restarts the configured provider. `POST {api_base_path}/server/{admin_path}/network/i2p/regenerate` requires `{"confirm":true}` and replaces the persisted destination key. The public `/api/healthz` response reports I2P feature status; `/api/autodiscover` includes the address only when I2P is enabled, running, and `i2p.expose` is true.

## User invite acceptance

The public auth API accepts `GET {api_base_path}/server/auth/invite/user/{token}` to validate a username-bound invite. A valid code returns `200` with `{ "valid": true, "username": "…", "expires_at": "…" }`; invalid, expired, or consumed codes return the same generic JSON `404` auth error. Complete an invite with `POST` and `{ "email": "…", "password": "…" }`. The browser form requires matching `confirm_password`. The API may include optional `confirm_password`; when supplied it must match `password`, or the request returns `422` without consuming the code. The server atomically creates the account with the invited username and consumes the single-use code. The response includes the account ID, username, masked email, and `active` or `pending_verification` status. Duplicate email addresses return a generic authentication error.

If email verification is required and SMTP is configured, the account stays pending until the emailed `/server/auth/verify/{token}` link is used. Otherwise the account is active after completion.

`POST /api/v1/server/auth/verify` accepts `{"token":"…"}` and returns `{ "verified": true }` after consuming the verification token. Invalid, expired, malformed, or replayed tokens return `400` with the generic `INVALID_VERIFICATION_TOKEN` error.

## Direct user activation

An account created by a Server Admin stays pending until its one-time activation link is used; the link expires exactly 24 hours after creation. `GET {api_base_path}/server/auth/activate/{token}` validates without consuming the token. The browser POST requires `password` and matching `confirm_password`. The API POST accepts `{ "password": "…" }` and optional `confirm_password`; when supplied, a mismatch returns `422` and leaves the token valid. Success returns `{ "status": "active" }`. Invalid, expired, or consumed tokens return the same generic `404 INVALID_ACTIVATION` response.

## Server Admin invite acceptance

Use `GET {api_base_path}/server/auth/invite/server/{token}` to validate a Server Admin invite without consuming a use. Complete it with `POST` and `{ "username": "…", "email": "…", "password": "…" }`. The browser form requires matching `confirm_password`. The API may include optional `confirm_password`; when supplied it must match `password`, or the request returns `422` and leaves the invite usable. The server validates and normalizes the submitted identity, creates the admin with an Argon2id password hash, and consumes one use atomically. Success returns `201` with `{ "admin": { "username": "…", "email": "masked" }, "status": "active" }`. Invalid fields return `400`, invalid, expired, consumed, or revoked invite tokens return the same `404 INVALID_INVITE`, and duplicate identities or exhausted invites return `409`. Invite completion does not create an API token; the new admin can explicitly create one after signing in.
