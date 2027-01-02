# Admin Panel

The server-admin panel manages the Caslink instance. Server admins are separate from regular user accounts. The first admin is the primary admin and cannot be deleted.

## Sign in

The login page is `/server/auth/login`; submit credentials there. Successful server-admin authentication redirects to `/server/{admin_path}`. The `server.admin_path` setting defaults to `administration` and is configurable. When the application uses a URL path prefix, public and admin page links, forms, and assets include that prefix; trusted reverse-proxy prefix headers take precedence over the configured `server.base_path`. Authenticated admin pages require an admin session. First-run setup and primary-admin recovery use the one-time setup token; subsequent setup and recovery forms include it as a hidden field and use CSRF protection. The initial token-entry form is the exception. The admin path is not disclosed by API autodiscovery.

The admin header shows the usernames of admins with unexpired web sessions and the total online count in a native dropdown. It displays usernames and online status only; IP addresses, session age, activity, and device details are not shown. This is the only UI surface that lists currently online admins. The `/admins` page and its API continue to expose only the signed-in admin account and aggregate administrator count.

The sidebar groups navigation into Server, Security, Network, Users, Cluster, and Help sections. Sections use native collapsible controls and open automatically when they contain the current page; Users and Cluster appear only when their features are enabled. Admin pages show a Dashboard-to-section-to-page breadcrumb, with the section label matching its sidebar group.

## First-run setup

On a new installation, follow the one-time setup instructions shown by the server. Setup creates the primary admin account. Protect the setup token and credentials, and complete setup before exposing the service to the public internet. The no-JavaScript wizard posts each step to its matching `/server/{admin_path}/setup/...` action and renders the next step without a redirect. The setup API provides status, verify, account, token, config, security, TOTP enrollment, services, complete, and credentials-recovery actions under `{api_base_path}/server/{admin_path}/setup/` (default `{api_base_path}`: `/api/v1`). The status response includes `is_complete` and `current_step` during first-run setup. See [Installation](installation.md) for setup and recovery.

## Primary-admin recovery

On an installed server, root runs `caslink --maintenance setup`, selects `credentials` or `mfa`, and types the matching confirmation phrase. Credentials recovery issues a setup token for `/server/{admin_path}/setup`; the primary admin enters it, sets a new password, and receives a replacement `profile` API token once. Existing MFA remains enabled. The separate `mfa` scope removes only the primary admin's TOTP, passkeys, and recovery keys. A restore also requires primary-admin verification with its one-time setup token. Additional admins and regular users can continue to sign in during primary-admin recovery. If a token was not disclosed on a TTY, root can rotate it with `caslink --maintenance setup-token` from an interactive terminal.

## Pages

The site announcements page is available at `/server/{admin_path}/announcements`. It lets server admins add or edit notice IDs, type, title, message, UTC display window, and dismissibility, or remove notices. An empty `announcements.messages` list hides all notices; there is no separate enable switch. IDs use lowercase letters, digits, or hyphens and are limited to 64 characters. Schedule values are entered in UTC and stored as ISO 8601 timestamps. Public pages show active notices only; visitors can dismiss eligible notices, which are recorded in the `dismissed_announcements` cookie.

The admin root `/server/{admin_path}` is the dashboard. Server-management sections are direct children of that root, as required by PART 17; there is no `/config` grouping segment. The admin's own profile and preferences use `/server/{admin_path}/{admin_username}/*`.

| Path | Purpose |
|---|---|
| `/` | Server status and overview |
| `/admins` | View only your own admin username and the aggregate admin count |
| `/admins/invite` | POST-only Server Admin invite action; returns a no-store result page showing the URL once (GET returns 405) |
| `/roles` | Create and manage regular-user roles and permission assignments |
| `/settings` | Core server configuration and browser privacy-signal handling (`Sec-GPC` is honored by default; `DNT` is optional and disabled by default) |
| `/branding` | Site identity and visual branding |
| `/web`, `/web/robots`, `/web/security`, `/web/well-known` | Web settings, crawl rules, security.txt contacts/expiry, and supported well-known entries with generated previews |
| `/pages` | Public page-content editors for About, Privacy, Help, Terms, and contact-form settings |
| `/pages/{about,privacy,terms}`, `/pages/help` | Edit sanitized operator content; About, Privacy, and Terms extend or override their built-in pages, and reset removes the branding entry |
| `/footer` | Edit custom footer HTML and review its sanitized and rendered previews |
| `/pages/contact` | Configure the public report form, its recipient, CAPTCHA provider, and success message; send a test email |
| `/privacy` | Configure data-sharing disclosures, consent banner text and position, cookie descriptions, retention, and third-party services; preview the selected consent message with `?preview=sold` or `?preview=unsold` |
| `/compliance` | Review enabled standards, assessment findings, data requests, breach records, reports, and upcoming compliance events; change standard settings with CSRF-protected forms. Creating a breach immediately alerts active Server Admins using the incident's saved standards and notification deadline; the `Notify users` action snapshots eligible accounts once and records per-recipient delivery results, including late notices. Breach details link to an identity-redacted authority-report download at `/compliance/breaches/{breach_id}/report?authority={standard}&format=json|md`. Configure SMTP under `/email` |
| `/tracking` | Select an analytics provider, configure its site ID and optional self-hosted URL, test a configured endpoint, and preview generated tags; analytics loads only after consent and is suppressed for Tor/I2P requests |
| `/pages/help` | Help and documentation content |
| `/ssl` | TLS configuration and certificate status |
| `/scheduler` | Scheduled task status, editable schedules, and task actions; schedule forms work without JavaScript |
| `/email` | SMTP host, port, credentials, TLS mode, sender address/name, and test email |
| `/email/templates` | List embedded email templates and their override state, including separate `user_welcome`/`admin_welcome`, recovery-key, maintenance-entry, self-healing-exhaustion, and maintenance-recovery templates; custom overrides are stored under `{config_dir}/template/email/` |
| `/email/templates/{name}` | Edit a template, preview unsaved content, send a `[TEST]` message to an optional recipient (defaults to the admin email), or reset a custom override with typed confirmation |
| `/contact` | Configure per-role email recipients and webhook transports for Admin, Security, Abuse, and General, plus postmaster and DPO contacts; test each role's configured transports |
| `/notifications` | Configure server-wide email event defaults and the disk warning threshold; SMTP and sender settings are under `/email`. The matching Bearer API is `GET`/`PATCH /api/{api_version}/server/{admin_path}/notifications`. |
| `/logs`, `/logs/audit` | Application and audit logs, format and syslog settings, filtered downloads, and audit-log export |
| `/logs/security/fail2ban` | Generate and download Fail2ban filter and jail files for manual operator installation; the page never changes Fail2ban or firewall settings |
| `/database` | View the active database driver, test a proposed connection, and save database settings for the next start |
| `/backup` | Backup and restore actions |
| `/maintenance` | Maintenance configuration |
| `/updates` | Check for releases and configure the `update.*` channel, automatic installation, deferral, and CLI/agent minimum versions; each setting is saved to the file that currently supplies it, or `server.yml` when only its default applies |
| `/info` | Build and runtime information |
| `/metrics` | Metrics status and configuration summary |
| `/billing/plans`, `/billing/providers`, `/billing/invoices`, `/billing/tax-rates`, `/billing/webhooks`, `/billing/accounts`, `/billing/credit-notes`, `/billing/reports`, `/billing/payment-attempts/unknown`, `/billing/audit` | Billing plans, providers, invoices, tax settings, payment attempts, reports, and audit |
| `/security/auth` | No-JavaScript authentication policy form for password rules, admin/user idle timeouts, activity extension, MFA controls, and OIDC/LDAP/SAML provider summaries |
| `/security/auth/{oidc,ldap,saml}`, each with `/new` and `/{provider}` | OIDC, LDAP, or SAML provider administration |
| `/security/tokens` | Admin API token list; CSRF-protected rotate and revoke forms post to `/security/tokens/{id}/rotate` and `/security/tokens/{id}/revoke` |
| `/security` | Server security overview, including the masked operator token and its regeneration form |
| `/security/encryption` | Current at-rest encryption-key version, last rotation, and the sensitive key-rotation form |
| `/security/settings` | Admin path, endpoint rate limits, CORS/CSP/HSTS, account lockout, and IP-block policy |
| `/security/ratelimit` | Rate-limit settings |
| `/security/firewall` | Firewall rules |
| `/security/blocked-ips` | Active IP blocks, manual blocks, expiration cleanup, and repeat-offender escalation |
| `/security/allowlist` | YAML-seeded entries are read-only; admin-added entries persist in the shared server-list table. The IP-check form posts to `/security/allowlist/check` and renders the matching CIDR and description without JavaScript |
| `/security/locked-accounts` | Locked user accounts; CSRF-protected unlock forms post to `/security/locked-accounts/{kind}/{id}/unlock` |
| `/security/keypair` | Security-report OpenPGP key generation, rotation, publication, retirement, and installation-secret rotation |
| `/security/reports`, `/security/reports/{tracking_id}` | Security report triage and status |
| `/security/thanks` | Manage public security researcher acknowledgments, including visibility and opted-in name or handle |
| `/network/tor` | Tor availability and hidden-service status |
| `/network/i2p` | I2P eepsite status and configuration |
| `/network/geoip` | GeoIP configuration and status |
| `/network/blocklists` | Blocklist configuration and status |
| `/domains`, `/domains/{domain}` | Custom-domain moderation |
| `/users` | User list |
| `/{admin_username}/profile` | The signed-in admin's own profile and username settings |
| `/{admin_username}/profile/security` | The signed-in admin's TOTP and passkey enrollment, recovery keys, and per-passkey rename/delete controls |
| `/{admin_username}/profile/security/totp/recovery-keys` | Regenerate TOTP recovery keys after current-password and second-factor verification; the new keys are shown once |
| `/{admin_username}/profile/security/recovery-keys/ack` | Activate only the TOTP or passkey setup bound to the acknowledged one-time recovery-key ID |
| `/{admin_username}/preferences` | The signed-in admin's own display preferences |
| `/{admin_username}/notifications` | The signed-in admin's notification center |
| `/{admin_username}/notifications/clear` | Clear this admin's notification-center records after the confirmation dialog |
| `/{admin_username}/notifications/preferences` | The signed-in admin's notification preferences |
| `/users` | List users and create a pending account; SMTP sends a one-time activation link, otherwise the page shows the link once for manual sharing |
| `/users/invites` | User invitations |
| `/orgs/{slug}/security/audit` | Server-admin view of an organization's audit events; each view is recorded in the server audit log |
| `/moderation/users`, `/moderation/users/{id}` | Search and inspect users; profile email is masked, and detail shows the avatar, profile fields, active sessions, and no-JavaScript disable/enable/delete controls |
| `/moderation/orgs`, `/moderation/orgs/{slug}`, `/moderation/orgs/new` | Review organization aggregates without member email addresses, create an organization with an active user as its initial owner, and use typed confirmation for delete, disable, and enable actions |
| `/moderation/orgs/invites` | In invite mode, issue, display once, list, and revoke hash-stored organization creation codes; the bearer API returns the code once, and the browser reveals it on the page only after redirect |
| `/nodes`, `/nodes/add`, `/nodes/settings`, `/nodes/{node}` | Cluster node status, registration, node identity settings, and per-node telemetry details |

This project implements PART 34, so regular-user administration pages and API routes (`/users`, `/users/invites`, `/users/roles`, and `/moderation/users`) are mounted. Registration mode controls public self-registration; it does not disable account administration. Organization moderation is mounted only when PART 35 Organizations is enabled; creation-code pages and actions additionally require organization creation mode `invite`. Billing routes follow their project feature activation. This project declares PART 36, so its custom-domain administration routes are registered; the `features.custom_domains` settings configure domain limits and rules rather than enabling or disabling the feature.

The blocklist page reads `security.blocklists` and provides no-JavaScript
forms to save enforcement settings, add or remove extra sources, enable or
disable sources, trigger source or all-source updates, and check an IP. The
built-in `firehol_level1` source is always active and read-only. Changes are
stored atomically in the file that currently supplies each setting (or
`server.yml` for defaults) and applied without a restart. In Cluster Mode,
shared settings are stored in the cluster database.

Email delivery is enabled by a successful SMTP check at startup and after settings are saved. `auto` uses implicit TLS on port 465 and otherwise upgrades with STARTTLS when the relay advertises it; `starttls` requires the upgrade, `tls` always starts with TLS, and `none` sends without encryption. SMTP credentials are never sent unless TLS is active. The settings page stores each non-secret value in the file that currently supplies it (or `server.yml` for defaults), and stores the password in `secrets.yml`. In Cluster Mode, shared settings use the cluster database.

Cluster join tokens are bound to the joining node's RFC 1123 hostname, are single-use, expire after 15 minutes, and cannot be reused for 90 days after acceptance. The admin page redirects after creation and reveals the token once through a short-lived, one-use HTTP-only cookie; it never places the token in the URL. The join request sends only the token, hostname, and application version and uses the authentication rate limit. The existing node consumes the token but leaves `used_by` empty; before redeeming the token, the joining node validates its saved node ID, display name, and Public URL, then connects to the shared database and atomically records its own node identity and `used_by`. It requests a restart only after that registration succeeds. The bootstrap encrypts each field using AES-256-GCM with a fresh nonce, a version byte, and associated data bound to the cluster ID, canonical hostname, and JSON field path. The payload includes the database/cache connection, shared secrets, connection TLS files, and the consumed token row ID; it does not carry local files or node identity suggestions. Before requesting its restart, the joining node imports shared configuration into its generated `server.d/cluster.yml` and shared asset files into its own `{data_dir}/assets/`. Listener, SSL, and path settings remain node-local.

Node identity settings are available at `/nodes/settings` without JavaScript. Set a cluster-unique node ID before joining, a display name, and the node's public HTTPS URL. The ID cannot change after the first successful join. Saving a public URL resolves every address, rejects non-public destinations, pins a validated address, and requires the node's health endpoint to return HTTP 200 with a healthy status over valid TLS.

The `/nodes` page also manages the optional global cluster automation key. Its CSRF-protected set and remove forms require a fresh proof matching the current admin session method, the enrolled second factor when required, an exact typed confirmation, and a 10–500 character reason. The key is accepted only on set, stored as a SHA-256 hash, and never displayed or returned by the API after the operation. While configured, the page shows the warning that this non-expiring key has global Server Admin authority.

Server admins can review a specific organization's audit stream at `/server/{admin_path}/orgs/{slug}/security/audit`. The page supports date, event type, actor, target, and text-search filters. Every view is recorded as `admin.org_audit_viewed`; organization members use the separate `/orgs/{slug}/security/audit` page.

Actions such as disabling or enabling users, changing settings, enrolling or disabling MFA, or restoring backups use POST forms protected by CSRF. User details and account controls live under `/moderation/users/{id}`. Directly created accounts remain pending until the user sets and confirms a password at `/server/auth/activate/{token}`; the token link is shown once when SMTP cannot deliver it. Server Admins can manage the admin path, endpoint rate limits, CORS/CSP/HSTS, account lockout thresholds, and IP-block escalation durations at `/server/{admin_path}/security/settings` with or without JavaScript. Duration controls use integer seconds. Allowlisted addresses bypass IP-block enforcement; they still must authenticate normally.

On `/security`, the operator token is displayed only in masked form. Its
regeneration action posts to
`POST /server/{admin_path}/security/token/regenerate`, requires fresh
authentication with the current session method and a second factor when
enabled, and displays the replacement once. Sessions authenticated with the
old operator token are revoked immediately. On `/security/encryption`,
`POST /server/{admin_path}/security/secrets/{name}/rotate` rotates
`installation_secret` or `encryption_key`; the form requires the admin's
current password, the typed word `ROTATE`, and a 10–500 character reason.
Installation-secret rotation is also available from `/security/keypair`.

The `/backup` page lists available archives, creates and verifies manual backups, updates retention and hourly-incremental settings, and tests the restore set: the newest dated full archive plus each available daily and hourly incremental, including each incremental's referenced base. It also offers no-JavaScript restore with typed `RESTORE` confirmation. A manual backup may use an optional one-time archive password. Setting or changing the archive password requires the current admin password and a matching confirmation; it is encrypted at rest and never displayed. Deleting an archive requires typing its exact filename, and a full backup is protected while a retained incremental depends on it. For an encrypted restore, enter both the archive password and a new scheduled-backup password. Every archive includes `app_secrets.json` with all current and previous `app_secrets` rows, including key grace-period rows; archives missing the required installation, cookie-signing, or CSRF secret are rejected during restore. Restore replaces those rows in SQLite and seeds a remote database only when its `app_secrets` table is empty. Online restore verifies the archive first, returns `202`, places the server into maintenance mode, stops scheduled writers, restores after the store closes, and requests a supervisor restart. The backup API exposes archive listing, details, deletion, download, verification, retention settings, and restore; see [API](api.md#admin-api) for its routes and request fields.

Web administration is available at `/web`, `/web/robots`, `/web/security`, and `/web/well-known`. Robots and security settings update the public `robots.txt` and `security.txt` responses; well-known previews render the currently served entry. Each setting form works without JavaScript and includes CSRF protection.

The database page reads the saved connection settings while identifying the running driver separately. Select a driver and continue to show its applicable connection fields; this works without JavaScript. Test Connection opens the submitted database and checks connectivity without saving or initializing schema. Save validates the typed connection settings and stores password, libSQL token, and credential-bearing connection URLs in `secrets.yml`; secret inputs remain blank, and an empty password or token preserves its saved value. Saving requires a restart before the new database driver becomes active and does not reset the database in the running process.

The `/logs` page includes format and syslog controls. Valid settings are saved and applied by hot reload. Its format test renders a fixed sample without writing to a log or contacting syslog. Log-entry requests use a bounded newest-first cursor, a case-insensitive literal search over rendered messages and structured non-secret fields, and optional UTC RFC 3339 `since`/`until` bounds (inclusive lower, exclusive upper); they return at most 500 entries. Filtered exports use a case-sensitive substring over stored raw lines and a maximum of 100,000 entries; their `since` bound is inclusive and `until` is exclusive. Downloads are streamed and capped at 100 MiB. JSON exports use newline-delimited JSON and preserve each stored JSON entry under `entry`. Fail2ban files are generated from the configured log directory and only downloaded or copied by the administrator.

The `/contact` page configures email recipients and webhook URLs for the four server contact roles, along with postmaster and DPO details. It shows webhook URLs only to authenticated Server Admins; webhook signing secrets are never shown or returned by APIs. A test queues a sample notification through each configured transport. See [Integrations](integrations.md#outbound-webhooks) for payload, signature, and retry behavior.

## Admin API

The admin API exposes `GET` and `PATCH {api_base_path}/server/{admin_path}/tracking` for validated analytics settings (`analytics.provider`, `analytics.id`, and `analytics.url`). Settings are written to the file that currently supplies them, or `server.yml` when only defaults apply; Cluster Mode stores shared settings in the database.

User-registration invites can be listed with `GET /users/invites`, created with `POST /users/invites`, inspected with `GET /users/invites/{id}`, and revoked with `DELETE /users/invites/{id}` beneath the admin API base. These endpoints require an admin-scoped bearer token. The list and server-rendered page show all invitations with active, used, expired, or revoked status; only active invitations have a revoke action. Creation accepts `{ "username": "…", "expires_at": "RFC3339 timestamp or null", "role": "user" }`; `role` is optional and defaults to `user`. The expiry is at most seven days ahead; omitted or `null` expiry uses the fixed seven-day default. The response includes the invite ID, one-time code, bound username and role, expiry, and `max_uses: 1`, with `Cache-Control: no-store`. The server-rendered `/users/invites` page offers `1h`, `6h`, `24h`, `48h`, and `7d` expiry choices, defaults to `7d`, and lets the admin choose a regular-user role. It redirects with `303` and reveals the URL once on the next page load through an encrypted, owner-bound delivery record. Server Admin invite creation is separate: its form is on `/admins`, and its POST-only `/admins/invite` action returns a no-store result page with the URL once; that route has no GET destination and answers `405` to GET.

The admin API is rooted at `{api_base_path}/server/{admin_path}/` (default `{api_base_path}`: `/api/v1`). First-run `/setup/*` API endpoints require the one-time setup token as a Bearer credential on every request and do not create a setup session. No-JavaScript forms carry the token in a hidden field, including setup-scoped TOTP actions. After setup, administrative endpoints require an `adm_` bearer token. The PART 34 admin API exposes regular-user management endpoints. Other implemented endpoints cover recovery-key regeneration, server settings and branding, page-content settings (`GET /pages`, `GET`/`PATCH /pages/{about,privacy,help,terms}`, `GET`/`PATCH /pages/contact`, and `GET`/`PATCH /footer`), help content, server information, scheduler tasks and history, maintenance, Tor and I2P status/configuration, custom-domain moderation, OIDC/LDAP/SAML provider management, locked-account and blocked-IP management, lockout and IP-block policy, OpenPGP security-report keys and reports, and the signed-in admin's profile, TOTP/passkeys, preferences, and notification preferences. A `usr_` or `org_` token cannot access these routes. The OpenAPI page lists exact request and response schemas.

The Scheduler page posts each task's `schedule` to `/scheduler/{id}`; the validated cron expression is persisted and restored at startup. The matching Bearer API is `PATCH /api/{api_version}/server/{admin_path}/scheduler/{id}` with a `schedule` field. Enable and disable use their dedicated `/scheduler/{id}/enable` and `/scheduler/{id}/disable` endpoints. Invalid schedules return `422`; critical tasks cannot be disabled.

Server Admin account lifecycle endpoints are `DELETE /admins/{username}`, `POST /admins/{username}/disable`, and `POST /admins/{username}/enable`. Delete accepts no body and cannot remove the primary admin. Disable and enable require a JSON `reason` between 10 and 500 characters and return `username`, `status`, `changed`, and `active_sessions_revoked`. Disabling revokes all sessions and API tokens; enabling does not restore those credentials. An admin cannot disable their own account, and the last active admin cannot be disabled. Missing accounts return `404`, invalid state changes return `409`, and invalid reasons return `422`.

The user moderation API includes `POST /moderation/users/{id}/disable` and `/enable` with no request body. Disable is idempotent, revokes all active user sessions, and returns `{ "id": "…", "status": "disabled" }`. Enable is idempotent and returns `active` or `pending_verification` when email verification is still pending. `DELETE /moderation/users/{id}` requires exact username confirmation and a 10–500 character reason. If the account owns an organization, it returns `409 ORG_OWNERSHIP_TRANSFER_REQUIRED` with the owned slugs and leaves the account unchanged; the owner can transfer ownership and the moderator can retry. Otherwise it disables login, revokes sessions and API tokens, and returns `202` with `purge_after` 30 days later. The daily privacy cleanup removes account-owned data after retention.

Admin self-service pages live below `/server/{admin_path}/{admin_username}/`. The profile page changes the signed-in admin's username and password, and shows the masked API-token list. Password changes require the current password and, when enabled, a current TOTP code or recovery key; other admin sessions are revoked and a security email is attempted. Posting to `/profile/token` rotates the admin's API token, revokes previous tokens, and displays the new plaintext once. Posting an existing same-admin `adm_` token and current credentials to `/profile/token/existing` adopts it as the profile token without echoing its value; any prior profile token is revoked, and agent-scoped, expired, revoked, or another admin's tokens are rejected generically. The profile security page supports naming individual passkeys and deleting them after current-password confirmation. TOTP recovery keys can be regenerated after verifying the current password and a TOTP code or recovery key; the old keys stop working and the replacement set is shown once. Admin TOTP enrollment and every passkey registration return recovery keys once and an opaque acknowledgement ID. Each credential remains pending until the admin submits that ID with `acknowledged=true` to `/profile/security/recovery-keys/ack`; the CSRF-protected form and bearer API share the same one-use activation contract. The notification center lists recent notifications, supports marking one or all read and clearing the center without JavaScript, and shows the unread count in the admin header. Clearing removes only that admin's notification-center records; security audit events remain in the audit log. Successful browser sign-ins notify other admins who have the `admin_login` WebUI preference enabled. Security notification preferences cannot be disabled. Email notification choices are unavailable until SMTP is configured; saving WebUI choices without SMTP preserves the existing email preferences.

## Operational notes

- Configure backups and verify that the backup destination is writable and has sufficient space.
- Restrict metrics and admin access at the network boundary.
- Keep provider credentials and generated recovery material private.
- Review the audit log for security-relevant administrative actions.
- A required template reset runs automatically at server startup without confirmation. A stale database has its application tables dropped, then app-owned config, data, database, cache, log, and backup contents are cleared. Local SQLite files and journals with a current database record are kept. Connection settings, config `ssl/`, config and data `tor/` and `i2p/`, and the audit log files and directory are preserved. There is no backup to restore; complete setup and reconfigure the instance again. See [Automatic reconfiguration reset](installation.md#automatic-reconfiguration-reset).

## Network settings

The **Network** page shows listener addresses and ports, TLS state, trusted proxies, and Tor/I2P status. Admins can change the listener address and port or edit additional trusted proxy IPs and CIDRs. DNS names are invalid. Listener changes require a server restart; trusted proxy changes apply immediately. The browser form works without JavaScript and accepts one trusted proxy per line. Bearer-authenticated clients can read and update the same settings at `{api_base_path}/server/{admin_path}/network` using GET and PATCH.

## Logs

The Logs page lists available log files. Open a file to view newest-first entries, choose a page size, search by a case-insensitive literal substring, and optionally filter by UTC RFC 3339 `since` and `until` bounds (inclusive lower, exclusive upper). Results are bounded to 500 entries per response and use an opaque cursor for the next page; changing filters starts at the newest first page. Downloads and filtered exports are available separately. The entry view's **Auto-refresh: ON/OFF** link works without JavaScript: ON adds `refresh=30` and renders a 30-second meta refresh; OFF removes the parameter. While enabled, the server shows the newest first page with the same filters. Non-audit logs can be cleared after typing the required confirmation; the audit log is append-only and has no clear action.

## SSL and certificate renewal

The SSL page edits the TLS listener and Let's Encrypt settings with a CSRF-protected form. It shows the active certificate source and expiry and provides a no-JavaScript renewal action. For DNS-01, the page lists configured variable names and common-provider fields, links to lego's provider documentation, and accepts write-only credentials after current-password reauthentication. It never displays credential values. App-managed certificates can be renewed from the page or through `POST {api_base_path}/server/{admin_path}/ssl/renew`; system-managed and local certificates are not renewable by the app. Changing the TLS listener requires a restart.

## Updates

The Updates page selects the release channel, automatic-install policy, defer period, and minimum CLI/agent versions. It supports a manual check, typed `UPDATE` confirmation before applying a staged release, and per-admin dismissal of an available version. Successful page, API, scheduled, and CLI checks share the persisted server update result. The server CLI's `--status` displays that result without making a release request. The corresponding bearer API is documented in [API](api.md#admin-api).

## Tor network settings

The **Network → Tor** page shows the runtime status and lets an authorized admin edit `tor.enabled` (default `true`), `tor.use_network`, and `tor.allow_user_preference`. The binary path and other Tor configuration values are not editable or returned by this page or its API. `tor.expose` remains a configuration-only setting that controls publication of the onion address on public surfaces. The page supports a no-JavaScript validation action, saving, an explicit restart action, and confirmed address regeneration. Vanity-address generation progress is server-rendered; use its Refresh link to see current progress. The API is available at `{api_base_path}/server/{admin_path}/network/tor`; `/validate` and `/restart` are POST actions.

## I2P network settings

The **Network → I2P** page reports provider state, provider type, SAM address, destination, and uptime. Authorized admins can enable or disable the eepsite, configure the provider binary and optional external SAM bridge, validate settings without saving, request a restart, or regenerate the destination after explicit confirmation. `i2p.expose` is configuration-only: it controls public address exposure and is not shown or returned by the page or API. Tunnel, signature, and bootstrap values are fixed by the application. Regeneration replaces the persisted destination keys and therefore changes the eepsite address. The settings API is available at `{api_base_path}/server/{admin_path}/network/i2p` with GET and PATCH; validation, restart, and confirmed regeneration use the corresponding `/validate`, `/restart`, and `/regenerate` actions.

## Regular-user invitations

A Server Admin creates a user invite by choosing the username, expiry, and regular-user role in `/users/invites`, or by sending `POST /users/invites` with `{"username":"…","expires_at":"RFC3339 timestamp or null","role":"user"}`. The role defaults to `user`, the expiry is capped at seven days, and the one-time code is bound to the username and role. The invite table shows active, used, expired, and revoked history; only active invitations can be revoked. The browser action redirects to the invite page and reveals the link once; the API returns the code once with `Cache-Control: no-store`.

Server Admin invite creation is available on the `/admins` page. The browser posts to `/admins/invite`, which has no GET handler and returns `405` for GET; a successful POST returns a no-store result page showing the invitation URL once. The bearer API `POST /admins/invite` returns the one-time URL in its JSON response with `Cache-Control: no-store`. Both forms accept an optional future RFC 3339 expiry and `max_uses` from 1 to 100, with `0` for unlimited uses; omitted or `null` expiry means no expiry.

The recipient opens `/server/auth/invite/user/{token}`, supplies a unique email address, password, and matching `confirm_password`, and cannot change the invited username. A mismatch leaves the invite usable. The matching API `GET /server/auth/invite/user/{token}` validates the code; `POST` accepts `{ "email": "…", "password": "…" }` and may include optional `confirm_password`. A supplied confirmation must match the password or the request returns `422` without consuming the invite. The response includes the created account with a masked email and `active` or `pending_verification` status. The registration page requires matching `confirm_password`; the registration API accepts only `username`, `email`, and `password`. Private mode returns 404 for the public `/server/auth/register` page.

When email verification is required and SMTP is available, the account remains pending until the recipient uses the emailed verification link. Otherwise, the account becomes active after invite completion.

Admin user list and detail responses show masked email addresses; Server Admins do not see users' full email addresses.
