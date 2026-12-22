## Project description

Caslink is a secure, mobile-first, fully self-hosted URL shortener written in Go that ships as a single static binary with zero external dependencies. It targets individuals and teams who want the control of self-hosting without the operational complexity of multi-service stacks. Any visitor can shorten links, track clicks, generate QR codes, and manage custom branded domains — all features ship to all users with no tier gating. Organizations layer collaborative ownership and RBAC on top of the individual model. A built-in billing module lets operators optionally monetize their instance, and a federation protocol lets instances discover and sync public links with one another.

## Project variables

project_name:     caslink
project_org:      webappsgo
internal_name:    caslink
internal_org:     webappsgo
app_name:         Caslink
official_site:    https://caslink.casapps.us
maintainer_name:  casjay
maintainer_email: git-admin@casjaysdev.pro
api_version:      v1
multi_user:       true
organizations:    true
custom_domains:   true

## Business logic

**Target users:**
- Individuals who want a self-hosted alternative to commercial link shorteners
- Small teams and organizations needing collaborative link management
- Operators wanting to run a monetized link-shortening service for others

**Features:**
- **URL shortening**: random alphanumeric short codes (default 6 chars) or custom slugs; configurable min length; reserved word blocking
- **Link options**: password protection, geo-restriction, device targeting, expiration date, public/private visibility, UTM passthrough
- **Click analytics**: per-click recording of timestamp, referrer, user-agent, device type, country and city via GeoIP; real-time dashboard per link; aggregate reports across owned links; bot exclusion configurable
- **QR codes**: on-demand generation for any short link in PNG, SVG, or PDF; customizable color, logo overlay, error correction level, and quiet zone
- **Bulk operations**: import links from CSV or JSON; export owned links to CSV or JSON
- **Multi-user accounts**: public registration (operator-configurable); Argon2id password hashing; TOTP 2FA (RFC 6238, QR setup, 10 single-use recovery codes); Passkeys/WebAuthn; "remember this device" (30-day cookie); OIDC, LDAP, and SAML identity providers with first-login account confirmation
- **Organizations**: up to 5 orgs per user (configurable); roles: owner, admin, member; org-scoped API tokens; ownership transfer; audit log for all permission and link changes
- **Custom domains**: up to 5 per user, 20 per org (configurable); DNS TXT verification with exponential-backoff retry; automatic SSL via Let's Encrypt (HTTP-01, DNS-01); apex and subdomain support
- **Admin panel**: server-wide configuration including database connections and hot-reloaded log formats/syslog, bounded filtered log export and generated Fail2ban files, user and org moderation, domain management, scheduler status, manual backup trigger, system health, admin self-service MFA, lockout and IP-block controls — see PART 17
- **Security disclosure**: encrypted vulnerability-report intake, managed OpenPGP key publication, researcher status tracking, and an audited admin review workflow
- **Notifications**: operator-configured email and signed webhook delivery for server, security, and scheduled-task events
- **Network privacy**: automatic Tor hidden-service support when Tor is available, optional I2P eepsites, and configurable trusted proxies and IP allow/block lists with an admin allowlist match checker
- **Browser privacy**: optional Global Privacy Control and Do Not Track handling, plus configurable site-data clearing after security-sensitive actions
- **Installable web app**: progressive-enhancement PWA with offline access limited to static assets and public information pages
- **Billing** (optional, operator opt-in): subscription plans with monthly/yearly pricing; Stripe, Paddle, PayPal, or Manual provider; invoicing, dunning, usage tracking; disabled by default
- **Federation** (optional): peer instances exchange signed URL announcements; paginated pull sync with since/until range; discovery via `/.well-known/caslink`; disabled by default

**Data models:**
- Link: short_code, long_url, title, description, user_id, org_id, custom_code flag, password_hash (Argon2id), expires_at, public/private, tags, UTM fields
- Click: url_id, ip_hash (anonymized), country, city, user_agent, browser, OS, device, referrer, is_bot, clicked_at
- User: username (unique), email (unique, optional), password_hash (Argon2id), TOTP secret, passkey credentials, recovery keys, trusted devices, sessions
- Organization: name, slug, owner_id, members (with roles), org-scoped API tokens
- CustomDomain: domain, owner_type (user/org), owner_id, verification_token, ssl_cert (encrypted), verified_at
- SecurityReport: tracking_id, encrypted report and contact payloads, severity, state, and disclosure metadata
- ClusterNode: node_id, hostname, version, health state, and heartbeat timestamp
- AuditEvent: append-only JSON Lines in `audit.log`; `audit_log` is its queryable mirror in `server.db`

**Database table storage ownership:** `server.db` owns `uploads`, `audit_log`, `srv_cluster_join_tokens`, `cluster_nodes`, `nodes`, `learned_origins`, `cluster_metadata`, `config`, `config_meta`, `admin_sessions`, `rate_limits`, `scheduler_tasks`, `scheduler_history`, `backups`, `app_secrets`, `app_secret_revocations`, `security_reports`, `security_thanks`, `security_pgp_key`, `security_pgp_export_limits`, `captcha_challenges`, and `webhook_deliveries`. `users.db` owns `admins`, `admin_security_pubkeys`, `server_roles`, `users`, `urls`, `clicks`, `click_daily_stats`, `qr_codes`, `schema_migrations`, `user_preferences`, `user_consents`, `user_data_requests`, `user_reauthentication_proofs`, `sessions`, `tokens`, `revoked_tokens`, `api_tokens`, `server_config`, `org_audit_log`, `organizations`, `org_members`, `custom_domains`, `custom_domain_audit`, `password_resets`, `invites`, `email_verifications`, `user_activations`, `totp_secrets`, `passkeys`, `webauthn_users`, `webauthn_challenges`, `reauth_proofs`, `recovery_keys`, `recovery_acknowledgements`, `user_sessions`, `user_notifications`, `admin_notifications`, `org_tokens`, `password_history`, `trusted_devices`, `partial_sessions`, `account_auth_failures`, `account_auth_lockouts`, `security_ip_auth_failures`, `security_ip_blocks`, `admin_email_changes`, `admin_notification_emails`, `admin_preferences`, `org_audit_exports`, `org_audit_retention`, all `billing_*` tables, and all `federation_*` tables. These are logical database roles; PART 10 controls whether a deployment stores them in separate SQLite files or a shared remote database. Runtime additions must use the owning role above. Test-only tables and temporary migration tables are not application storage.

**Business rules:**
- Short codes are random alphanumeric; minimum length configurable (default 6); custom codes 3–50 chars
- Passwords hashed with Argon2id — see PART 11; never bcrypt
- API tokens follow `{prefix}_{32_alphanumeric}` format: `adm_` (admin), `usr_` (user), `org_` (org) — see PART 11
- Session tokens are cryptographically random opaque IDs stored as hashed values; admin sessions in server.db (`admin_sessions`), user sessions in users.db (`user_sessions`) — see PART 10
- Rate limiting: 5 login attempts per 15 min, 3 password-reset per 1 hour — see PART 11
- Enumeration mitigation: identical error messages and constant-time comparison for wrong-password vs no-such-user
- GeoIP used as risk signal only, never as sole access gate — see PART 20
- Audit log append-only; never contains raw credentials — see PART 11
- Billing is purely optional monetization; all features available to all users regardless of billing status
- Billing account deletion cancels active provider subscriptions and removes provider customer, saved payment-method, and token records wherever supported. Paddle customers are archived when its merchant-of-record rules prevent deletion; PayPal transaction history remains under PayPal's recordkeeping where no payer-deletion operation exists. Provider-required financial records may remain with the provider, but Caslink deletes local billing history and keeps deletion processing until every supported provider cleanup action succeeds.
- Federation disabled by default; operators opt in via config

**Endpoints (WHAT, not paths — see PART 14 for route patterns):**
- Resolve/redirect a short code to its destination (301 or 302, configurable per link)
- Create a short link (authenticated users; anonymous creation configurable)
- Get link details and click statistics
- Update or delete a link
- Bulk import links from CSV or JSON
- Bulk export owned links
- Generate QR code for a link
- User registration, login, logout, password reset, 2FA setup/verify
- Manage user profile, settings, API tokens, sessions, security settings
- Create, manage, and leave organizations; invite members; transfer ownership
- Add and verify custom domains; manage SSL certificates
- Admin: user and org moderation, server config, scheduler, backup, system health
- Server info pages: about, help, privacy, terms, contact
- Submit and track encrypted security reports; publish the project security key and disclosure policy
- Configure admin security, notification delivery, cluster join tokens, and I2P eepsite status

**Data sources:**
- SQLite (default, single-node) or PostgreSQL/MySQL/SQL Server for cluster deployments — see PART 10
- SAML service-provider support uses `github.com/supatype/saml` v0.7.0, a maintained fork of `crewjam/saml` carrying the namespace-validation fixes for Go advisory GO-2026-6909; upstream `crewjam/saml` remains affected — see AI.md PART 28 and PART 37
- GeoIP database (sapics/ip-location-db, no API key required) stored at `{data_dir}/security/geoip/` and updated on schedule — see PART 20
- IP/domain blocklists downloaded from configured sources and cached at `{data_dir}/security/blocklists/` — see PART 19
- CVE/security feeds cached at `{data_dir}/security/cve/` — see PART 19

### Homepage

- `title`: `app_name`
- `description`: the branding tagline (`about.tagline`)
- `lead_component`: `url-shortener-form`
- Anonymous link creation is enabled by default so a first run works without account setup; operators can disable it with `caslink.url.allow_anonymous_creation`.
- The homepage is the shortening tool. Its successful result is shown directly below the form; it has no separate feature or command sections.

### UI components

| Name | Block and elements | Variants | States |
|------|--------------------|----------|--------|
| `url-shortener-form` | `.url-shortener-form` form with a labeled destination URL, optional custom code, CSRF token, and `.url-shortener-submit` button; successful creation renders the short link directly below the form | `lead` | `default`, `hover`, `active`, `focus-visible`, `disabled`, `loading`, `invalid`, `created` |

### Page routes

| Path | Method | Description |
|------|--------|-------------|
| `/server/federation` | GET | Browse public federation peers and shared announcements |
| `/server/build-events` | GET | Receive the current public build stamp as a server-sent event stream; the stream stays open and sends keep-alive comments until the client disconnects |
| `/server/{admin_path}/federation` | GET | Manage federation peers and imported announcements |
| `/server/{admin_path}/federation/peers` | POST | Add a federation peer from the admin form |
| `/server/{admin_path}/federation/enabled` | POST | Update whether federation is enabled |
| `/server/{admin_path}/federation/peer-action` | POST | Perform an action on a configured federation peer |
| `/server/{admin_path}/federation/imported/purge` | POST | Purge imported federation announcements |
| `/server/{admin_path}/{admin_username}/notifications` | GET | View the authenticated admin's notification center; `Accept: application/json` returns the same current history and unread count |
| `/server/{admin_path}/billing/plans` | GET | Manage billing plans |
| `/server/{admin_path}/billing/providers` | GET | Review configured billing providers |
| `/server/{admin_path}/billing/invoices` | GET | Review and record billing invoices |
| `/server/{admin_path}/billing/tax-rates` | GET | Manage billing tax rates |
| `/server/{admin_path}/billing/webhooks` | GET | Review billing webhook deliveries |
| `/server/{admin_path}/billing/accounts` | GET | Review billing accounts |
| `/server/{admin_path}/billing/credit-notes` | GET | Review billing credit notes |
| `/server/{admin_path}/billing/reports` | GET | View billing reports |
| `/server/{admin_path}/billing/payment-attempts/unknown` | GET | Review unresolved billing payment attempts |
| `/server/{admin_path}/billing/audit` | GET | Review billing audit history |
| `/server/{admin_path}/billing/plans` | POST | Create a billing plan |
| `/server/{admin_path}/billing/plans/{plan_id}` | POST | Update a billing plan |
| `/server/{admin_path}/billing/plans/{plan_id}/deactivate` | POST | Deactivate a billing plan |
| `/server/{admin_path}/billing/providers/{provider_id}/credentials` | POST | Update billing provider credentials |
| `/server/{admin_path}/billing/providers/{provider_id}/test` | POST | Test a billing provider connection |
| `/server/{admin_path}/billing/providers/{provider_id}/settings` | POST | Update billing provider settings |
| `/server/{admin_path}/billing/invoices/{invoice_id}/payments` | POST | Record a manual invoice payment |
| `/server/{admin_path}/billing/credit-notes` | POST | Create a billing credit note |
| `/server/{admin_path}/billing/payment-attempts/{attempt_id}/resolution` | POST | Resolve an unknown billing payment attempt |
| `/server/{admin_path}/moderation/orgs` | POST | Create an organization and assign its initial owner, except when organization creation is disabled |
| `/server/{admin_path}/moderation/orgs/{slug}/disable` | POST | Disable an organization |
| `/server/{admin_path}/moderation/orgs/{slug}/enable` | POST | Enable an organization |
| `/server/{admin_path}/moderation/orgs/{slug}/delete` | POST | Soft-delete an organization after typed confirmation and reason |
| `/server/{admin_path}/moderation/orgs/invites` | GET | Manage organization creation codes in invite mode |
| `/server/{admin_path}/moderation/orgs/invites` | POST | Issue a one-use organization creation code |
| `/server/{admin_path}/moderation/orgs/invites/{invite_id}/revoke` | POST | Revoke an organization creation code |
| `/server/{admin_path}/moderation/orgs/new` | GET | Enter organization details and select the initial owner |
| `/server/{admin_path}/orgs/{slug}/security/audit` | GET | Review organization audit events as a Server Admin |
| `/server/terms` | GET | Read the current terms of service |
| `/server/preferences/tokens` | GET | Review and manage browser preference synchronization tokens |
| `/server/preferences/tokens` | POST | Create, rotate, or revoke a preference synchronization token |
| `/users/dashboard` | GET | View the signed-in user's dashboard |
| `/users/notifications` | GET | View the signed-in user's notification center; `Accept: application/json` returns the same current history and unread count |
| `/users/profile` | GET | View and update the signed-in user's profile |
| `/users/settings/privacy` | GET | Review privacy and consent settings |
| `/users/settings/privacy` | POST | Save privacy and consent settings |
| `/users/urls/bulk` | GET | Review bulk link import and export tools |
| `/users/urls/{code}` | GET | View and manage an owned short link |
| `/users/urls/{code}` | POST | Update or delete an owned short link |
| `/users/domains/{domain}/verify` | GET | Review domain verification status |
| `/orgs/invite/accept/{token}` | GET | Review an organization membership invitation before accepting it |
| `/orgs/invite/accept/{token}` | POST | Accept an organization membership invitation |
| `/orgs/{slug}/domains/{domain}/verify` | GET | Review organization domain verification status |
| `/server/{admin_path}/billing/tax-providers/{provider_id}/credentials` | POST | Update tax provider credentials |
| `/server/{admin_path}/billing/accounts/{account_id}/tax-id/verification` | POST | Update billing tax ID verification |
| `/server/{admin_path}/billing/tax-rates` | POST | Create or update a billing tax rate |
| `/users/billing` | GET | View the current user's billing account and subscription; only when `server.features.billing.enabled` is true |
| `/users/billing/account` | POST | Create or update the current user's billing account; only when `server.features.billing.enabled` is true |
| `/users/billing/subscriptions` | POST | Start a subscription; only when `server.features.billing.enabled` is true |
| `/users/billing/subscriptions/{subscription_id}` | POST | Change a subscription plan; only when `server.features.billing.enabled` is true |
| `/users/billing/subscriptions/{subscription_id}/cancel` | POST | Cancel a subscription; only when `server.features.billing.enabled` is true |
| `/users/billing/payment-methods/{method_id}/delete` | POST | Remove an owned payment method; only when `server.features.billing.enabled` is true |
| `/users/billing/payment-methods/setup` | POST | Set up a payment method; only when `server.features.billing.enabled` is true |
| `/users/billing/invoices/{invoice_id}` | GET | View an owned invoice; only when `server.features.billing.enabled` is true |
| `/users/billing/invoices/{invoice_id}/export` | GET | Download an owned invoice export; only when `server.features.billing.enabled` is true (attachment, not a page) |

### Internal server routes

- `GET /server/build-events`: public, read-only build-change stream used by the PART 16 restart monitor; requires `Accept: text/event-stream`, has no request body or query fields, and returns `200 text/event-stream` with the current public build stamp in `X-Build` and an initial `event: build` whose `data` is that stamp. The connection stays open with a keep-alive comment every 15 seconds until the client disconnects or the server stops; it writes no persistent state and emits no audit event. A request that does not accept `text/event-stream` returns `406`; a writer without streaming support returns `500`. During maintenance the normal `503` response includes `Retry-After`; clients retry with the specified delay or bounded exponential backoff and jitter.

### API routes

- POST /api/{api_version}/server/auth/password/change-required: auth: restricted session cookie and matching `csrf_token` cookie / `X-CSRF-Token` header; purpose: complete a forced password change; request/response: `{ "new_password": "…" }`; applies password policy and history, rotates the web session cookie, and returns `{ "changed": true }`
- GET /api/{api_version}/users/{username}: auth: public; purpose: read a public user profile; request/response: username path; response is the standard JSON envelope with only public profile fields and returns 404 for private profiles
- GET /api/{api_version}/urls/{code}: auth: public; purpose: read public short-link details; request/response: path contains the short code; response is the standard JSON envelope with the permitted public link details
- GET /api/{api_version}/urls/{code}/stats: auth: public; purpose: read permitted click statistics; request/response: path contains the short code; response is the standard JSON envelope with permitted link statistics
- GET /api/{api_version}/urls: auth: user bearer token; purpose: list links visible to the token owner; request/response: pagination query; response is the standard JSON envelope with the owner's paginated link records
- POST /api/{api_version}/urls: auth: user bearer token; purpose: create a short link; request/response: destination and link options; response is the standard JSON envelope with the created link record
- PATCH /api/{api_version}/urls/{code}: auth: user bearer token; purpose: update an owned short link; request/response: path contains the short code and body contains changed link fields; response is the standard JSON envelope with the updated link record
- DELETE /api/{api_version}/urls/{code}: auth: user bearer token; purpose: delete an owned short link; request/response: path contains the short code; response is the standard JSON envelope confirming deletion
- GET /api/{api_version}/qr/{code}: auth: public; purpose: generate a QR image or document for a short link; request/response: path contains the short code and query selects supported format/options; response is the requested binary QR document
- GET /api/{api_version}/users/urls/export: auth: user bearer token; purpose: export owned short links; request/response: query selects CSV or JSON; response is the exported file
- POST /api/{api_version}/users/urls/import: auth: user bearer token; purpose: import short links; request/response: CSV or JSON file payload; response is the standard JSON envelope with import results
- GET /api/{api_version}/users/notifications: auth: user bearer token; purpose: read the signed-in user's notification center; request/response: no body; response is the standard JSON envelope with notification items and unread count
- GET /api/{api_version}/users/consents: auth: user bearer token; purpose: read the signed-in user's consent choices and append-only history; request/response: no body; response contains latest values and the user's history only
- PATCH /api/{api_version}/users/consents: auth: user bearer token; purpose: append consent choices for the signed-in account; request/response: `{ "consents": { "preferences": true, "analytics": false } }`; response confirms the submitted category values
- POST /api/{api_version}/users/consents/import: auth: user bearer token; purpose: import the current browser consent snapshot as the signed-in user's assertion; request/response: `{ "cookie_consent": "<percent-encoded compact JSON>" }`; response confirms import and never accepts an owner ID
- POST /api/{api_version}/users/reauthenticate/passkey/challenge: auth: user bearer token; purpose: issue a five-minute, single-use passkey assertion challenge bound to the account, current credential, origin, and RP ID; request/response: no body; response is `{ "challenge_id": "<opaque handle>", "public_key": { ... } }`
- POST /api/{api_version}/users/reauthenticate: auth: user bearer token; purpose: establish a 15-minute single-use identity proof bound to the current credential; request/response: `{ "password": "…", "second_factor": { "type": "totp|recovery_key|passkey", "proof": "…", "challenge_id": "…" } }`; passkey proof is a WebAuthn assertion object and requires the exact challenge ID; other factors forbid `challenge_id`; response is `{ "verified": true, "expires_at": "<RFC3339 UTC>" }`, and invalid, stale, or replayed proofs use `REAUTHENTICATION_REQUIRED`
- POST /api/{api_version}/users/data/export: auth: user bearer token plus fresh identity proof; purpose: queue or reuse an export of the signed-in user's personal data; request/response: no body; response is HTTP 202 with request ID and status URL
- GET /api/{api_version}/users/data/export/{export_id}: auth: requesting user bearer token; purpose: download that user's ready, unexpired data export; request/response: export ID path; response is the decrypted format-1 JSON export
- GET /api/{api_version}/users/data/requests/{request_id}: auth: requesting user bearer token; purpose: read that user's export or deletion request state; request/response: request ID path; response is the standard JSON envelope with state and timestamps only
- POST /api/{api_version}/users/data/delete: auth: user bearer token plus fresh identity proof; purpose: queue account deletion with a 24-hour cooling-off period; request/response: `{ "confirm": true }`; response is HTTP 202 with request ID, status URL, and a random one-time 256-bit status capability only when a new request is created; storage keeps only its SHA-256 digest; repeated requests do not disclose it again; HTTP 409 `ORG_OWNERSHIP_TRANSFER_REQUIRED` while the account owns an organization
- POST /api/{api_version}/users/data/delete/{request_id}/cancel: auth: requesting user bearer token plus fresh identity proof; purpose: cancel that user's queued deletion; request/response: request ID path and no body; response is HTTP 204
- GET /users/data/requests/{request_id}/status: auth: no account session after account deletion; purpose: render a CSRF-protected no-JavaScript form for the one-time status capability; response: terminal deletion status page without exposing the capability
- POST /users/data/requests/{request_id}/status: auth: no account session after account deletion; purpose: consume the one-time status capability from the CSRF-protected form body; response: terminal deletion status once, with the capability never placed in a URL or reusable browser storage
- POST /api/{api_version}/users/notifications/{notification_id}/read: auth: user bearer token; purpose: mark one owned notification as read; request/response: notification ID in the path; response is the standard JSON envelope with ID and read state
- POST /api/{api_version}/users/notifications/read-all: auth: user bearer token; purpose: mark all owned notifications as read; request/response: no body; response is the standard JSON envelope with the updated count
- DELETE /api/{api_version}/users/notifications: auth: user bearer token; purpose: clear the signed-in user's notification center; request/response: no body; response is HTTP 204 and audit records remain unchanged
- GET /api/{api_version}/users/{username}/urls: auth: bearer token owned by the named user; purpose: list the selected user's short links for CLI resource selection; request/response: username plus pagination query; response is the standard JSON envelope with the selected user's paginated links
- POST /api/{api_version}/users/{username}/urls: auth: bearer token owned by the named user; purpose: create a short link in the selected user scope; request/response: username plus destination and link options; response is the standard JSON envelope with the created link
- GET /api/{api_version}/users/{username}/urls/{code}: auth: bearer token owned by the named user; purpose: read a short link in the selected user scope; request/response: username and short code; response is the standard JSON envelope with permitted link details
- GET /api/{api_version}/users/{username}/urls/{code}/stats: auth: bearer token owned by the named user; purpose: read link statistics in the selected user scope; request/response: username and short code; response is the standard JSON envelope with permitted statistics
- PATCH /api/{api_version}/users/{username}/urls/{code}: auth: bearer token owned by the named user; purpose: update a short link in the selected user scope; request/response: username and short code plus changed link fields; response is the standard JSON envelope with the updated link
- DELETE /api/{api_version}/users/{username}/urls/{code}: auth: bearer token owned by the named user; purpose: delete a short link in the selected user scope; request/response: username and short code; response is the standard JSON envelope confirming deletion
- GET /api/{api_version}/resources/resolve/{name}: auth: user or organization bearer token; purpose: resolve a CLI resource name the token can access; request/response: resource name; response is the standard JSON envelope with the resolved user or organization type and name
- GET /api/{api_version}/orgs/{slug}/urls: auth: user or organization bearer token with organization membership; purpose: list organization-owned short links; request/response: organization slug plus pagination query; response is the standard JSON envelope with paginated organization links
- POST /api/{api_version}/orgs/{slug}/urls: auth: user or organization bearer token with organization membership; purpose: create an organization-owned short link; request/response: organization slug plus destination and link options; response is the standard JSON envelope with the created link
- GET /api/{api_version}/orgs/{slug}/urls/{code}: auth: user or organization bearer token with organization membership; purpose: read an organization-owned short link; request/response: organization slug and short code; response is the standard JSON envelope with permitted link details
- GET /api/{api_version}/orgs/{slug}/urls/{code}/stats: auth: user or organization bearer token with organization membership; purpose: read organization link statistics; request/response: organization slug and short code; response is the standard JSON envelope with permitted statistics
- PATCH /api/{api_version}/orgs/{slug}/urls/{code}: auth: user or organization bearer token with organization membership; purpose: update an organization-owned short link; request/response: organization slug and short code plus changed link fields; response is the standard JSON envelope with the updated link
- DELETE /api/{api_version}/orgs/{slug}/urls/{code}: auth: user or organization bearer token with organization membership; purpose: delete an organization-owned short link; request/response: organization slug and short code; response is the standard JSON envelope confirming deletion
- GET /api/{api_version}/billing/accounts: auth: user bearer token; purpose: read the current user's billing account; request/response: no path parameters; response is the standard JSON envelope with the owned account
- POST /api/{api_version}/billing/accounts: auth: user bearer token; purpose: create the current user's billing account; request/response: billing profile fields; response is the standard JSON envelope with the created account
- GET /api/{api_version}/billing/accounts/{account_id}: auth: user bearer token; purpose: read an owned billing account; request/response: path contains account ID; response is the standard JSON envelope with the account
- PATCH /api/{api_version}/billing/accounts/{account_id}: auth: user bearer token; purpose: update an owned billing account; request/response: path contains account ID and body contains billing profile changes; response is the standard JSON envelope with the updated account
- GET /api/{api_version}/billing/accounts/{account_id}/subscriptions: auth: user bearer token; purpose: list owned subscriptions; request/response: path contains account ID; response is the standard JSON envelope with subscriptions
- POST /api/{api_version}/billing/accounts/{account_id}/subscriptions: auth: user bearer token; purpose: create a subscription; request/response: path contains account ID and body contains selected plan and idempotency key; response is the standard JSON envelope with the subscription
- GET /api/{api_version}/billing/accounts/{account_id}/usage: auth: user bearer token; purpose: read billing usage aggregates; request/response: path contains account ID; response is the standard JSON envelope with usage aggregates
- GET /api/{api_version}/billing/accounts/{account_id}/invoices: auth: user bearer token; purpose: list owned invoices; request/response: path contains account ID; response is the standard JSON envelope with invoices
- GET /api/{api_version}/billing/accounts/{account_id}/payment-methods: auth: user bearer token; purpose: list owned payment methods; request/response: path contains account ID; response is the standard JSON envelope with payment methods
- POST /api/{api_version}/billing/accounts/{account_id}/payment-methods: auth: user bearer token; purpose: save a provider payment token reference; request/response: path contains account ID and body contains provider token reference; response is the standard JSON envelope with the saved method
- POST /api/{api_version}/billing/accounts/{account_id}/payment-method-setups: auth: user bearer token; purpose: create a payment-method setup session; request/response: path contains account ID and body contains provider choice; response is the standard JSON envelope with setup details
- GET /api/{api_version}/billing/accounts/{account_id}/export: auth: user bearer token; purpose: export owned billing account data; request/response: path contains account ID; response is the exported account file
- GET /api/{api_version}/billing/invoices/{invoice_id}: auth: user bearer token; purpose: read an owned invoice; request/response: path contains invoice ID; response is the standard JSON envelope with invoice details
- GET /api/{api_version}/billing/invoices/{invoice_id}/export: auth: user bearer token; purpose: export an owned invoice; request/response: path contains invoice ID and query selects CSV or PDF; response is the invoice file
- DELETE /api/{api_version}/billing/payment-methods/{method_id}: auth: user bearer token; purpose: remove an owned payment method; request/response: path contains method ID; response is the standard JSON envelope confirming removal
- GET /api/{api_version}/billing/subscriptions/{subscription_id}: auth: user bearer token; purpose: read an owned subscription; request/response: path contains subscription ID; response is the standard JSON envelope with subscription details
- PATCH /api/{api_version}/billing/subscriptions/{subscription_id}: auth: user bearer token; purpose: change an owned subscription plan; request/response: path contains subscription ID and body contains the requested plan change; response is the standard JSON envelope with the resulting subscription state
- DELETE /api/{api_version}/billing/subscriptions/{subscription_id}: auth: user bearer token; purpose: cancel an owned subscription; request/response: path contains subscription ID; response is the standard JSON envelope with cancellation state
- POST /api/{api_version}/billing/subscriptions/{subscription_id}/cancel: auth: user bearer token; purpose: cancel an owned subscription; request/response: path contains subscription ID; response is the standard JSON envelope with cancellation state
- POST /api/{api_version}/billing/subscriptions/{subscription_id}/resume: auth: user bearer token; purpose: resume an owned subscription; request/response: path contains subscription ID; response is the standard JSON envelope with the resumed subscription
- POST /api/{api_version}/billing/webhooks/{provider}: auth: provider-signed webhook; purpose: receive and deduplicate billing-provider events; request/response: provider event body and signature headers; response acknowledges accepted processing or returns a provider-compatible error
- GET /api/{api_version}/server/{admin_path}/{admin_username}/notifications: auth: admin bearer token owned by the named Server Admin; purpose: read that admin's notification history; request/response: optional unread=true query; response is the standard JSON envelope with notification items and unread count
- POST /api/{api_version}/server/{admin_path}/{admin_username}/notifications/{notification_id}/read: auth: admin bearer token owned by the named Server Admin; purpose: mark one owned notification as read; request/response: notification ID in the path; response is the standard JSON envelope with the ID and read state
- POST /api/{api_version}/server/{admin_path}/{admin_username}/notifications/read-all: auth: admin bearer token owned by the named Server Admin; purpose: mark all owned notifications as read; request/response: no body; response is the standard JSON envelope with the updated count
- DELETE /api/{api_version}/server/{admin_path}/{admin_username}/notifications: auth: admin bearer token owned by the named Server Admin; purpose: clear that admin's notification center; request/response: no body; response is HTTP 204 and audit records remain unchanged
- GET /api/{api_version}/server/{admin_path}/{admin_username}/notifications/preferences: auth: admin bearer token owned by the named Server Admin; purpose: read that admin's notification delivery preferences; request/response: no body; response is the notification preference object with WebUI and email event settings
- PATCH /api/{api_version}/server/{admin_path}/{admin_username}/notifications/preferences: auth: admin bearer token owned by the named Server Admin; purpose: update that admin's notification delivery preferences; request/response: JSON object containing changed WebUI and email event settings; response is the saved notification preference object, with required security alerts remaining enabled
- GET /api/{api_version}/federation/announcements: auth: signed federation peer; purpose: page through public URL announcements; request/response: since, until, limit, cursor, and signed peer headers; response is the standard JSON envelope with signed announcements and pagination
- POST /api/{api_version}/users/urls/{code}/federation: auth: user bearer token; purpose: publish or unpublish an eligible owned public link; request/response: path contains short code and body contains published boolean; response is the standard JSON envelope with publication state
- POST /api/{api_version}/orgs/{slug}/transfer: auth: organization owner; purpose: transfer ownership to an eligible member; request/response: organization slug and target member; response is the standard JSON envelope with the updated ownership
- GET /api/{api_version}/server/{admin_path}/billing/plans: auth: server-admin bearer token; purpose: list billing plans; request/response: optional status filters; response is the standard JSON envelope with plan records
- POST /api/{api_version}/server/{admin_path}/billing/plans: auth: server-admin bearer token; purpose: create a billing plan; request/response: plan name, currency, interval prices, and active state; response is the standard JSON envelope with the created plan
- PATCH /api/{api_version}/server/{admin_path}/billing/plans/{plan_id}: auth: server-admin bearer token; purpose: update a billing plan; request/response: plan ID and changed plan fields; response is the standard JSON envelope with the updated plan
- DELETE /api/{api_version}/server/{admin_path}/billing/plans/{plan_id}: auth: server-admin bearer token; purpose: deactivate a billing plan; request/response: plan ID; response confirms the plan is inactive and preserves existing subscriptions
- GET /api/{api_version}/server/{admin_path}/billing/providers: auth: server-admin bearer token; purpose: list billing provider state; request/response: no body; response includes enabled state, health, and credential-presence flags without secret values
- PATCH /api/{api_version}/server/{admin_path}/billing/providers/{provider_id}: auth: server-admin bearer token; purpose: update provider settings; request/response: provider ID and enabled/priority/test-mode fields; response is the saved provider state
- POST /api/{api_version}/server/{admin_path}/billing/providers/{provider_id}/credentials: auth: server-admin bearer token; purpose: replace provider credentials; request/response: provider ID and credentials; response confirms storage without returning secret values
- POST /api/{api_version}/server/{admin_path}/billing/providers/{provider_id}/test: auth: server-admin bearer token; purpose: test provider connectivity; request/response: provider ID; response contains the connection result and stable error code when unsuccessful
- GET /api/{api_version}/server/{admin_path}/billing/invoices: auth: server-admin bearer token; purpose: list invoices; request/response: supported pagination and status filters; response is the standard JSON envelope with invoice records
- POST /api/{api_version}/server/{admin_path}/billing/invoices: auth: server-admin bearer token; purpose: issue an invoice; request/response: account, line items, currency, and tax snapshot; response is the standard JSON envelope with the created invoice
- POST /api/{api_version}/server/{admin_path}/billing/invoices/{invoice_id}/payments: auth: server-admin bearer token; purpose: record an out-of-band invoice payment; request/response: invoice ID and payment reference/details; response is the standard JSON envelope with the payment result
- GET /api/{api_version}/server/{admin_path}/billing/tax-rates: auth: server-admin bearer token; purpose: list configured tax rates; request/response: optional region query; response is the standard JSON envelope with tax rates
- POST /api/{api_version}/server/{admin_path}/billing/tax-rates: auth: server-admin bearer token; purpose: create or update a tax rate; request/response: region, rate, and effective-date fields; response is the standard JSON envelope with the saved rate
- GET /api/{api_version}/server/{admin_path}/billing/webhooks: auth: server-admin bearer token; purpose: review webhook delivery state; request/response: optional status filter; response is the standard JSON envelope with event metadata and retry state
- GET /api/{api_version}/server/{admin_path}/billing/accounts: auth: server-admin bearer token; purpose: list billing accounts; request/response: supported pagination and status filters; response is the standard JSON envelope with account summaries
- POST /api/{api_version}/server/{admin_path}/billing/accounts/{account_id}/tax-id/verification: auth: server-admin bearer token; purpose: record tax-ID verification; request/response: account ID and verification result/reference; response is the updated account tax state
- POST /api/{api_version}/server/{admin_path}/billing/tax-providers/{provider_id}/credentials: auth: server-admin bearer token; purpose: replace tax-provider credentials; request/response: provider ID and credentials; response confirms storage without returning secret values
- GET /api/{api_version}/server/{admin_path}/billing/credit-notes: auth: server-admin bearer token; purpose: list credit notes; request/response: supported pagination and account filters; response is the standard JSON envelope with credit-note records
- POST /api/{api_version}/server/{admin_path}/billing/credit-notes: auth: server-admin bearer token; purpose: issue a credit note; request/response: invoice/account reference, amount, currency, and reason; response is the standard JSON envelope with the created credit note
- GET /api/{api_version}/server/{admin_path}/billing/reports: auth: server-admin bearer token; purpose: read billing aggregates and reconciliation status; request/response: optional reporting period; response contains the requested server-derived report
- GET /api/{api_version}/server/{admin_path}/billing/payment-attempts/unknown: auth: server-admin bearer token; purpose: list unresolved payment attempts; request/response: supported pagination; response is the standard JSON envelope with ambiguous attempt records
- POST /api/{api_version}/server/{admin_path}/billing/payment-attempts/{attempt_id}/resolution: auth: server-admin bearer token; purpose: resolve an ambiguous payment attempt; request/response: attempt ID and resolution; response is the updated attempt state
- GET /api/{api_version}/server/{admin_path}/billing/audit: auth: server-admin bearer token; purpose: read append-only billing audit events; request/response: supported pagination and filters; response contains audit metadata without provider credentials or raw payment data
- PATCH /api/{api_version}/server/{admin_path}/federation: auth: server-admin bearer token; purpose: enable or disable federation; request/response: enabled state; response is the saved federation state
- GET /api/{api_version}/server/{admin_path}/federation/peers: auth: server-admin bearer token; purpose: list pinned federation peers and sync state; request/response: no body; response omits private key material
- POST /api/{api_version}/server/{admin_path}/federation/peers: auth: server-admin bearer token; purpose: add a pinned federation peer; request/response: normalized HTTPS origin and verified/pinned public key; response is the saved peer record
- PATCH /api/{api_version}/server/{admin_path}/federation/peers: auth: server-admin bearer token; purpose: update peer enable or pinned-key state; request/response: peer ID and changed values; response is the updated peer record
- DELETE /api/{api_version}/server/{admin_path}/federation/peers: auth: server-admin bearer token; purpose: remove a federation peer; request/response: peer ID; response confirms removal
- POST /api/{api_version}/server/{admin_path}/federation/peers/key: auth: server-admin bearer token; purpose: explicitly rotate a peer's pinned key; request/response: peer ID and verified replacement public key; response is the updated key ID
- DELETE /api/{api_version}/server/{admin_path}/federation/imported: auth: server-admin bearer token; purpose: purge imported federation announcements; request/response: explicit purge confirmation; response confirms removed imported records
- POST /api/{api_version}/server/{admin_path}/email/test: auth: server-admin bearer token; purpose: send a test message to the authenticated admin's address; request/response: no body; response is `{"sent":true}`, 422 if the admin has no email, and 502 if SMTP delivery fails without exposing transport details
- GET /api/{api_version}/server/{admin_path}/info: auth: server-admin bearer token; purpose: read server build and runtime information; request/response: no body; response excludes secrets and sensitive host data
- GET /api/{api_version}/server/{admin_path}/maintenance: auth: server-admin bearer token; purpose: read maintenance settings and state; request/response: no body; response is the standard JSON envelope with current maintenance configuration
- PATCH /api/{api_version}/server/{admin_path}/maintenance: auth: server-admin bearer token; purpose: update maintenance settings; request/response: changed maintenance fields; response is the saved configuration
- GET /api/{api_version}/server/{admin_path}/tracking: auth: server-admin bearer token; purpose: read tracking and consent-gated provider settings; request/response: no body; response never returns provider secrets
- PATCH /api/{api_version}/server/{admin_path}/tracking: auth: server-admin bearer token; purpose: update tracking settings; request/response: provider and consent settings; response is the saved configuration with secrets masked
- GET /api/{api_version}/server/{admin_path}/{admin_username}/profile/email: auth: server-admin bearer token owned by the named admin; purpose: read the signed-in admin's email settings; request/response: admin username; response contains the current address and verification state
- PATCH /api/{api_version}/server/{admin_path}/{admin_username}/profile/email: auth: server-admin bearer token owned by the named admin; purpose: update the signed-in admin's email address; request/response: admin username and new address; response confirms the saved address and verification state
- PATCH /api/{api_version}/server/{admin_path}/{admin_username}/profile/security: auth: server-admin bearer token owned by the named admin; purpose: update the signed-in admin's security preferences; request/response: admin username and supported security fields; response is the saved security state

### JavaScript features

| Feature / file | Page or component | User action | Why HTML and CSS cannot do it |
|---------------|------------------|-------------|-------------------------------|
| Recovery key TXT download (`static/js/pages/recovery-key-download.js`) | User and Server Admin recovery-key pages | Select Download as TXT while one-time TOTP or passkey recovery keys are visible | The browser must assemble visible one-time values into a local file without sending them back to the server or embedding them in an attribute or URL |
| Passkey authentication (`static/js/pages/auth-passkey-login.js`) | Server Admin and regular-user sign-in pages | Choose sign in with a passkey | WebAuthn requires the browser's credential API to create an assertion from the server challenge |
| Server Admin passkey registration (`static/js/pages/admin-security-passkeys.js`) | Server Admin security page | Submit the passkey registration form and acknowledge saving recovery keys | WebAuthn requires the browser's credential API to create an attestation from the server challenge |
| Regular-user passkey registration (`static/js/pages/user-security-passkeys.js`) | Regular-user passkey security page | Register a passkey and acknowledge saving recovery keys | WebAuthn requires the browser's credential API to create an attestation from the server challenge |
| Debug component gallery (`static/js/pages/debug-gallery.js`) | Debug component gallery | Open and close the displayed popover and modal examples | The page demonstrates native component interaction states for visual review |
