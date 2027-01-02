# Integrations

This page describes integration surfaces currently exposed by Caslink. The server does not provide native mobile-app association files.

## External identity providers

The admin interface supports configuring named OIDC, LDAP, and SAML providers at `/server/{admin_path}/security/auth/{type}`. OIDC and LDAP providers have separate add (`POST .../{type}/new`), edit (`POST .../{type}/{provider}`), enable/disable (`POST .../{type}/{provider}/enabled`), test (`POST .../{type}/{provider}/test`), and typed-name removal (`POST .../{type}/{provider}/remove`) forms. Each provider defaults to enabled; its family must also be enabled before sign-in is offered. Provider configuration is stored in the server configuration and sensitive values are encrypted. The provider API is under `{api_base_path}/server/{admin_path}/security/auth/{type}/providers` (default `{api_base_path}`: `/api/v1`); it requires an admin-scoped bearer token (`adm_`). `PATCH .../{provider}` accepts `{ "enabled": true|false }` to change only that provider's enabled state.

The browser and client sign-in flows depend on enabled providers. Configure and test a provider in the admin interface before enabling it for users. LDAP sign-in is available at `/server/auth/ldap`; it lists only enabled LDAP providers, and each provider accepts credentials at `/server/auth/ldap/{provider}`. LDAP accounts are keyed by the configured immutable unique ID attribute (for example, `entryUUID` or Active Directory `objectGUID`), so renames and moves do not change their identity. DNs, usernames, and email addresses are never used as the external ID. Missing configured ID values fail with `503 PROVIDER_CONFIGURATION_ERROR`. The native API lists providers at `GET {api_base_path}/server/auth/ldap` and accepts `{ "username", "password" }` at `POST {api_base_path}/server/auth/ldap/{provider}`. Mapped identities receive a bearer token, or a `202` MFA challenge. A new identity that needs first-login username confirmation receives `202` with a five-minute `request_id` and browser `redirect_url`; the client opens that URL in the system browser and polls `POST {api_base_path}/server/auth/ldap/{provider}/exchange` until confirmation completes. The browser binds the transaction to an encrypted pre-auth cookie and removes the request ID from the page URL before rendering. The account is created only after username confirmation, the LDAP password is never stored, and replayed or expired transactions return `400 INVALID_REQUEST`. Invalid providers or credentials and disabled mapped accounts share `401 INVALID_CREDENTIALS`. Use TLS for provider endpoints and keep client secrets, bind credentials, and SAML signing keys private. Enabled SAML providers publish SP metadata at `/server/auth/saml/{provider}/metadata`; administrators can download the XML and view the certificate fingerprint and expiry from the provider page. For SAML, relative `sp_cert_path` and `sp_key_path` values resolve under `{config_dir}/ssl/`, while absolute paths are used unchanged. The files must be regular files rather than symlinks or devices. Caslink repairs the operator key's `0600` mode and service-user ownership at startup; if the material is missing, unreadable, or mismatched, only that provider is disabled and Server Admins see a notice. The server does not ship Google or GitHub-specific presets.

## Outbound webhooks

Webhook URLs use the canonical `contact.{role}.webhooks.{transport}` keys in `secrets.yml`. Their generated `contact.{role}.webhooks.{transport}_secret` signing keys are also stored there. Configure the four roles on `/server/{admin_path}/contact`; the page shows URLs to authenticated Server Admins, and each test queues a sample through every configured transport for that role. Delivery is queued in the server database and uses HTTPS POST. DNS answers are validated and pinned for each connection; loopback, private, link-local, carrier-grade NAT, and metadata-service addresses are refused, and redirects are not followed. Timeouts, connection errors, `408`, `429`, and `5xx` responses retry with exponential delays of 1 minute, 5 minutes, 15 minutes, 1 hour, 6 hours, and 24 hours; a longer `Retry-After` delays the next attempt. Other `4xx` responses and redirects are permanent failures. Retries retain the same UUID v7 `X-Webhook-ID` and use a fresh `X-Webhook-Timestamp`. The `X-Webhook-Signature` is `sha256=` followed by an HMAC-SHA256 of the request body; the User-Agent is `caslink/{version}` and carries no server origin. The signing key is never returned by APIs or displayed in the admin panel.

Built-in adapters support generic JSON, Discord, Slack, and Telegram. Other transports require an explicit project declaration in `IDEA.md`. Webhook payloads are summaries and never include security-report bodies or contact details. Delivery failures are rate-limited in logs. The `/notifications` admin page configures notification-center retention and email event defaults; the signed-in admin's notification center and personal preferences are separate pages.

## API discovery and documentation

Clients can request `GET /api/autodiscover` before selecting an API version. It returns server connection information and enabled capabilities. OpenAPI JSON is served at `/api/swagger` and at `{api_base_path}/server/swagger` (default `{api_base_path}`: `/api/v1`). The browser documentation is at `/server/docs/swagger`. The GraphQL console and endpoint are at `/server/docs/graphql`; `/api/graphql` and `{api_base_path}/server/graphql` accept public-data queries over POST and GET. GraphQL has no mutations or token-gated reads; use REST for authenticated reads and writes.

The API base path is configurable. See [API Reference](api.md) for authentication and route families.

## Custom domains and certificates

Users manage domains at `/users/domains`; organization owners and administrators use `/orgs/{slug}/domains`. Both pages provide server-rendered add, detail, DNS, SSL, verification, and delete flows that work without JavaScript. Ownership is verified by publishing the TXT value at `_verify.{domain}`; routing records do not prove ownership.

The versioned API is rooted at `{api_base_path}` (default `/api/v1`). User domain routes are under `{api_base_path}/users/domains`, and organization routes are under `{api_base_path}/orgs/{slug}/domains`. They provide list, add, detail, subdomain-coverage and web-use controls, DNS instructions, SSL status/configuration, renewal, verification, and deletion operations. This project has no domain-targetable resource type, so domains always serve the owner's main namespace and target-change routes are not mounted. `POST .../{domain}/subdomains` accepts `{"cover_subdomains":true|false}`; covered names are created verified without their own TXT token and do not count against the owner's domain quota. `POST .../{domain}/web` accepts `{"web_enabled":true|false}`; disabled names return `404` and are excluded from certificate renewal and canonical-domain selection. Turning coverage off suspends covered rows; turning it back on restores rows suspended for that reason. Organization mutations require an owner or administrator role. See [API Reference](api.md) for the relative route table.

The server supports automatic certificate issuance through the configured ACME challenge/provider. DNS verification and issuance require the domain to resolve correctly and the server to have the required network access. The server serves ACME HTTP-01 challenges at `/.well-known/acme-challenge/{token}` while a challenge is active.

Server admins manage all custom domains at `/server/{admin_path}/domains` and `/server/{admin_path}/domains/{domain}`. The detail page provides CSRF-protected POST forms for suspend, unsuspend, force-delete, and SSL renewal; force-delete requires typing the exact domain name. The versioned admin API exposes SSL renewal for any domain.

## GeoIP and blocklists

The built-in scheduler refreshes the four `sapics/ip-location-db` MMDB files
from its latest GitHub release. GeoIP is always active and stores the databases
under `{data_dir}/security/geoip`; it requires no MaxMind account. Country and
content policies are configured on the GeoIP administration page. GeoIP may
deny requests as one security layer, but never grants access or replaces
authentication and authorization. Missing, stale, or failed lookups fail open
for GeoIP while the rest of the security pipeline remains active. The city
database uses DB-IP data and requires the attribution on the About page.

The blocklist manager always loads the built-in FireHOL Level 1 IP feed and
supports operator-managed IP and domain feeds. It refreshes feeds daily, keeps
the last valid copy when an update fails, and fails open when no usable copy is
available. Feeds must use HTTPS and resolve only to public IP addresses. A
fetch is limited to 64 MiB transferred (including compressed bytes) and 256
MiB after decompression; oversized or invalid feeds never replace the cached
copy. Administrators can manage sources and inspect their status at
`/server/{admin_path}/network/blocklists`. See [API Reference](api.md#blocklist-management)
for API operations.

## Metrics

Metrics are enabled by default and expose Prometheus at `/server/metrics` and the versioned path `{api_base_path}/server/metrics` (default `{api_base_path}`: `/api/v1`). Unversioned aliases are `/api/metrics` and `/metrics`; the root alias is enabled by default. The `prometheus`, `grafana`, and `loki` services have separate bearer tokens generated into `secrets.yml`; tokens are never accepted in query parameters. The Grafana endpoint returns an importable dashboard. The Loki endpoint returns a JSON delivery-status snapshot with no log content or remote probe. Restrict metrics paths at the network boundary even when token authentication is enabled. The admin metrics page reports status and configuration; it is not the scrape endpoint.

## Tor

Tor hidden-service support is enabled by default and starts when the `tor` executable is available. Server Admins can disable it with `tor.enabled` on the **Network → Tor** page or in configuration. The server owns a dedicated Tor process and reports its hidden-service address through authorized status and autodiscovery fields. Missing Tor or Tor startup failure does not prevent the HTTP server from starting. See [Configuration](configuration.md) for Tor settings.

## Standards endpoints

Caslink serves `/.well-known/security.txt`, `/.well-known/llms.txt` (also aliased at `/llms.txt`), `/.well-known/change-password`, and active ACME HTTP-01 challenge paths. `/.well-known/pgp-key.asc` exists exactly while the security-report PGP keypair exists, and `security.txt` includes its `Encryption` field for the same period; there is no separate publication toggle. `/.well-known/caslink` is available when federation is enabled. Other unsupported `/.well-known/` paths return `404`.

## Federation

Federation is disabled by default. Enable `server.features.federation.enabled` in the admin panel or configuration before publishing links or accepting federation traffic. The server creates an Ed25519 identity at `{data_dir}/federation/ed25519.key`; keep the data directory private and backed up. `GET /.well-known/caslink` publishes the protocol version, node/key IDs, public key, and feed URL only while enabled.

Add peers from the server admin Federation page by entering their HTTPS origin and the identity fields obtained from `/.well-known/caslink`. Verify the key out of band before saving it. Origins must resolve only to public IP addresses. Peer requests use Ed25519 signatures, five-minute timestamp bounds, and replay-protected nonces. The built-in scheduler pulls signed announcement pages every five minutes; failures are isolated per peer and reflected in peer status.

Users explicitly publish and unpublish eligible public, non-password-protected links from the link-management page or federation API. Imported public announcements are browsable at `/server/federation` and are stored separately from local links, so they cannot change or replace them. Disabling federation stops feed and sync operations while preserving imported records. Admins can purge imported announcements from the Federation page or `DELETE {api_base_path}/server/{admin_path}/federation/imported`; the purge leaves local links, publications, and peer records intact.

See [API Reference](api.md) for discovery, feed, user publication, and admin peer routes. Billing is an optional product capability; see [Billing](billing.md) for setup and the current API surface.

## I2P

Caslink supports an application-managed I2P eepsite. When `i2pd` is available, the server starts it with app-owned configuration, data, and log directories and connects to its SAM interface. Otherwise, the server can use an already-running SAM bridge at `i2p.sam_address`. SAM session control and stream forwarding use separate connections. The eepsite destination key is persisted so its address remains stable across restarts. The dedicated loopback HTTP backend is started before the SAM stream is forwarded.

I2P is enabled by the container-computed default or the saved `i2p.enabled` setting. `I2P_ENABLED` seeds that setting on the first run only; the `--i2p` flag can override it at every start. Set `i2p.expose: true` in configuration to include a running I2P address in public autodiscovery; this setting is not editable through the admin page or API. Admins can inspect status, change the enable, binary, and external SAM settings, restart the provider, or explicitly regenerate the destination from the I2P network settings page. Tunnel, signature, and bootstrap values are fixed by the application.
