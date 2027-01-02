# Security

This page describes Caslink's authentication boundaries, data protection, and vulnerability reporting process.

## Authentication and sessions

- Account passwords are hashed with Argon2id. API tokens are stored as SHA-256 hashes and displayed only when created or rotated.
- Server administrators and regular users are separate account types. The primary server administrator cannot be deleted.
- Server administrators can view only their own account details and the aggregate administrator count at `/server/{admin_path}/admins`; that page does not expose other administrators' identities or credentials. The admin header has the sole exception: a dropdown shows usernames of admins with unexpired web sessions and their online status, without IP addresses, session age, activity, or device details.
- Server Admin invitation links are hash-stored and time-limited, with one use by default. An administrator can choose 1–100 uses or explicitly request unlimited uses (`0`). Acceptance creates an account after validating the invite and submitted username, email, and password; it does not issue an API token.
- Browser sessions are opaque, server-side session IDs in `HttpOnly` cookies. Admin and user sessions are stored and validated separately; API tokens are not browser session tokens.
- Admin sessions have a fixed 30-day absolute lifetime and user sessions a fixed 7-day absolute lifetime. Both expire after 24 hours of inactivity by default; activity extends the idle timeout without extending the absolute lifetime. The administrator's Session Timeout setting applies to both account types. Refreshing a browser session rotates its ID and invalidates the previous ID immediately; bearer tokens cannot use the refresh endpoint. Cookies use `Secure` on HTTPS, `HttpOnly`, and `SameSite=Strict` by default.
- API credentials use distinct scopes: `adm_` for server administration, `usr_` for user access, and `org_` for organization access. A user or organization token cannot access server-admin routes.
- Login, registration, password reset, and other exposed authentication flows are rate-limited. Password reset tokens are single-use and stored as hashes.
- Username reminders accept an email address but return the same response for every address; the username is emailed only when a verified account matches.
- Regular users manage account and optional notification addresses at `/users/settings/email`. Account changes require the current password and TOTP when enabled; notification changes require the current password. While verification and SMTP are available, the old address remains active until the emailed link is confirmed by a CSRF-protected POST. Otherwise, the new address is applied and marked verified immediately. Security notices use the account address. General notification email uses the separate verified notification address where the event supports it; an unset notification address falls back to the account address.
- Browser sign-ins from a previously unseen IP address or browser create a security notice and, when SMTP is available, a login-alert email. The alert follows password, MFA, OIDC, and LDAP sign-ins after authentication succeeds.

## Multi-factor authentication

Server Admins and regular users can enroll TOTP and WebAuthn passkeys for their own accounts. Admins manage factors on their profile security page; regular users manage them at `/users/security`. Passkey registration requires the current password; every new passkey stays inactive until the account acknowledges saving its one-time recovery keys. TOTP enrollment also stays inactive after the six-digit code is verified; it activates only after the account acknowledges saving the one-time recovery keys. Each acknowledgment uses a short-lived, single-use ID bound to the pending credential and recovery-key set. Recovery keys are stored as SHA-256 hashes and accepted once. A login requiring a second factor does not receive a full account session until that factor is verified.

The browser TOTP setup posts to `/users/security/2fa/start` and `/users/security/2fa/verify`. The recovery-key page displays each key once and submits a CSRF-protected acknowledgment to `/users/security/recovery-keys/ack`. Passkey registration uses `/users/security/passkeys/registration/start` and `/users/security/passkeys/registration/complete`; the browser WebAuthn ceremony requires JavaScript. Incomplete enrollment expires after 15 minutes.

## External identity providers

Administrators can configure identity providers through the admin security settings. OIDC, LDAP, and SAML sign-in are supported. SAML uses signed SP-initiated AuthnRequests by default, browser-bound RelayState, signed assertion validation against the IdP metadata certificate, audience and ACS checks, time-window validation, and replay protection. IdP-initiated sign-in is rejected unless explicitly enabled for that provider. First-time external Server Admins choose a local fallback password, entered twice, on the browser username-confirmation page; the password is checked against the configured policy and stored as an Argon2id hash so local sign-in remains available if the provider is down. Regular users do not set this admin fallback password. SAML first-login username confirmation follows the same browser flow as OIDC and LDAP. SAML single logout requires signed logout messages and is available only when enabled for the provider. Provider credentials and signing keys are sensitive configuration and should be kept private.

## Authorization

- Server administrators manage Caslink settings and operations; they are not privileged operating-system users.
- Regular users own their links and account settings.
- Organization permissions are scoped to membership and role. Organization credentials do not grant server-administration access.
- Server-rendered frontend forms use CSRF protection for state-changing browser requests. Backend `/api/**` and compatibility routes never require or validate CSRF tokens; an API route may be public or require the credential defined by that route's contract.

CSRF settings are `server.csrf.enabled`, `server.csrf.secure`, and `server.csrf.exempt_paths`. CSRF is enabled by default; disable it only for an installation with no browser forms. `secure: auto` sets the CSRF cookie's `Secure` attribute when the resolved request is HTTPS; `true` always sets it and `false` leaves it unset. Exempt paths apply only to frontend routes. Backend `/api/**` and compatibility routes never issue or check application CSRF tokens. Frontend state-changing requests authenticated with a Bearer token, safe methods, WebSocket upgrades, and configured frontend exemptions bypass the token check. Other cookie-authenticated requests validate it when they come from a cross-site or unknown origin; public frontend forms validate it on every state-changing submission, including same-origin posts. The token uses the `csrf_token` cookie and `X-CSRF-Token` header or form field. It contains a 32-byte random base64url nonce and an HMAC-SHA256 signature. Frontend GET requests issue or refresh invalid tokens; tokens rotate on login, logout, account switch, and privilege change. Cross-site and unknown-origin protection also checks `Origin` or, when absent, `Referer`.

## Operator token and key rotation

The operator token (`server.operator_token`) is the built-in global `adm_` credential for
operator-only APIs, debug endpoints, and maintenance actions. It is generated
and saved in `secrets.yml` on first start, then shown once in the startup
banner. The admin security page at `/server/{admin_path}/security` shows only a
masked value. Regeneration requires fresh authentication using the current
session's method: `current_password` for a password session or the current
`server_token` for an operator-token session, plus a second factor when the
admin account has one. The replacement is shown once; the previous token
immediately stops working and sessions authenticated with it are revoked.
Password-authenticated admin sessions remain valid.

The admin security pages also expose manual rotation for
`security.encryption_key` and `installation_secret`. Rotations require the
admin's current password, the typed confirmation `ROTATE`, and a reason of 10
to 500 characters. Each rotation writes an audit event and retains the prior
key for its grace period: 30 days for the encryption key and 7 days for the
installation secret. Installation-secret rotation re-encrypts the PGP private
key and preserves validation of in-flight security-report IDs during the
grace period. Encryption-key rotation re-encrypts dependent data and, in
Cluster Mode, distributes the new key and version to the other nodes. Both
rotations are refused while a previous value remains or the database or
cluster is degraded. The CLI `--maintenance secret rotate {name}` uses the
same rotation service and supports only these two keys.

## Transport and stored data

Serve public traffic over HTTPS. Caslink can manage certificates for configured hostnames, and renewals run through the built-in scheduler. Sensitive values and security reports are encrypted at rest where specified by server configuration; credentials and raw tokens must not be included in logs.

Request URLs use only trusted origins. A request `Host` is accepted only when it belongs to the configured or inferred host set; otherwise the resolver falls back to configured values. MCP and browser WebSocket origin checks do not trust a matching `Origin` and `Host` by themselves, which prevents DNS-rebinding requests from treating an attacker-controlled hostname as this server. Own origins come from `server.public_origin`, configured `DOMAIN` hosts and their inferred wildcard, exposed Tor or I2P addresses, trusted-proxy observations, and (only when no public origin or `DOMAIN` is set) the node's own hostnames and interface addresses.

Tor hidden-service support is enabled by default and starts when a Tor executable is available. Server Admins can disable it with `tor.enabled` on the **Network → Tor** page or in configuration. Overlay startup is best-effort and does not prevent the HTTP listener from starting.

## Public endpoints

Health, API discovery, public documentation, public information pages, short-link redirects, and explicitly public link data are reachable without an account. Metrics endpoints are available only when enabled and may require a service token. Review the server configuration and network exposure before publishing operational endpoints.

The `/.well-known/` namespace includes `security.txt`, `llms.txt`, `change-password`, active ACME HTTP-01 challenge responses, and `pgp-key.asc` while a security-report keypair exists. `caslink` is served while federation is enabled. Other paths are not served unless an enabled feature defines them.

## Privacy and terms pages

`/server/privacy` and `/server/terms` use localized built-in project text. The privacy page covers data collection, use, security, retention, storage, cookies, rights, and third-party services. It also reports deployment settings from `server.privacy`: whether data is sold or stored on the server, cookie descriptions, retention, sharing conditions, and third-party services. The sold state selects the matching localized data-use and consent text and exposes opt-out controls only when enabled. The page reports when the current request is not protected by TLS and uses the configured DPO email when present; otherwise it links to the security page. The built-in terms cover acceptance, account responsibilities, acceptable use, submitted content, termination, liability, changes, and governing law.

The built-in terms default to United States law and do not name a legal entity. Operators can replace them through the admin Pages editor; review and customize the jurisdiction and entity details for the deployment.

The JSON endpoints `{api_base_path}/server/privacy` and `{api_base_path}/server/terms` return the corresponding page content in the standard `{ok, data}` envelope, localized using the request language. Privacy includes summary, cookie categories, data handling, tracking, retention, third parties, conditional CCPA data, and built-in policy text. Terms returns Markdown content and its format.

## Security reporting

Use the human-readable [security overview](https://caslink.casapps.us/server/security) to see the active reporting channels and instructions. Researchers can read the server's `security.txt` at `https://caslink.casapps.us/.well-known/security.txt` and use the security-report form linked from the overview. The form's `security_id` is short-lived; open the overview to get the current form link rather than reusing an old one. Read the [disclosure policy](https://caslink.casapps.us/server/security/policy) before testing. Do not publish vulnerability details in public issues.

Security reports are encrypted before they are persisted. When the project OpenPGP key exists, report bodies use that key; otherwise the server uses AES-256-GCM. Researcher contact details are encrypted separately. A researcher may provide a public key to receive encrypted status updates, but a key is not required. Acknowledgments contain only the tracking ID and status URL, not report content.

Researchers who opt into public credit appear on `/server/security/thanks`, ordered newest first. Administrators can manage visibility and the displayed name or handle at `/server/{admin_path}/security/thanks`; this does not change the researcher's original credit preference.

## OpenPGP key management

Administrators manage the project security-report keypair in `/server/{admin_path}/security/keypair`. The private key is encrypted with a key derived from the installation secret and stored with owner-only permissions. The public key is available at `https://caslink.casapps.us/.well-known/pgp-key.asc` exactly while a keypair exists; the `/server/security` overview reports its availability and fingerprint. Generation and rotation publish the public key to configured keyservers, with durable retries for temporary failures. Exporting the private key, rotating, or deleting it requires the administrator's password and a reason and is recorded in the audit log. Backups include the keypair and keyserver publication state so encrypted reports remain decryptable after restore.

## Public security endpoints

- `https://caslink.casapps.us/.well-known/security.txt` — active security contacts, policy, and the encryption key when a keypair exists.
- `https://caslink.casapps.us/.well-known/pgp-key.asc` — public key when a keypair exists; otherwise this returns `404`.
- `https://caslink.casapps.us/.well-known/change-password` — browser password-change discovery route.
- `https://caslink.casapps.us/.well-known/llms.txt` — generated AI-discovery information; also available at `/llms.txt`.
- `https://caslink.casapps.us/.well-known/caslink` — federation metadata while federation is enabled; otherwise this returns `404`.
- `https://caslink.casapps.us/.well-known/acme-challenge/{token}` — active HTTP-01 certificate validation only.
- `https://caslink.casapps.us/server/security` — current reporting channels and PGP status.
- `https://caslink.casapps.us/server/security/policy` — coordinated disclosure policy.
- `https://caslink.casapps.us/server/healthz` and `https://caslink.casapps.us/api/v1/server/healthz` — health endpoints.

Unknown `/.well-known/*` entries return `404`. WebFinger, OpenID Provider Metadata, Android App Links, Apple association and MTA-STS are not enabled by this project.

## Audit and monitoring

Security-sensitive administrator and account actions are recorded in the audit system. Audit records must not contain raw credentials, tokens, passwords, or recovery keys. Review server logs and audit records for suspicious login, token, and configuration activity.
