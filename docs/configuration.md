# Configuration

## Files

The default configuration directory is `/etc/webappsgo/caslink` on Linux and
BSD, `/Library/Application Support/webappsgo/caslink` on macOS, and
`%PROGRAMDATA%\webappsgo\caslink` on Windows. The application container uses
`/config/caslink`. Set `CONFIG_DIR` or pass `--config` to select another
directory.

| File or directory | Purpose |
|-------------------|---------|
| `{config_dir}/server.yml` | Base configuration, created on first run. Any setting may be stored here. |
| `{config_dir}/server.d/*.yml` | Optional overrides in byte-wise filename order; `.yml` and `.yaml` files count. Hidden files, backups, other extensions, and subdirectories are ignored. A drop-in may be a symlink to any target; it is read through the link, but the target is never written, chmodded, or chowned. A group- or world-writable target is ignored because its permissions cannot be repaired through the link. Settings supplied by a symlinked drop-in cannot be changed through the WebUI, API, or CLI. `server.d/` itself may also be a symlink. |
| `{config_dir}/server.d/cluster.yml` | Generated cluster settings, applied after all hand-written drop-ins in Cluster Mode. |
| `{config_dir}/secrets.yml` | The single credentials file, merged after configuration files. |

## Precedence

Settings are merged from lowest to highest priority:

`built-in defaults` → `server.yml` → `server.d/` drop-ins in byte-wise name order → `server.d/cluster.yml` (Cluster Mode only) → `secrets.yml` → every-start environment variables → command-line flags.

For example, if `server.port` is `8080` in `server.yml`, `8443` in
`server.d/20-listener.yml`, and `9000` in the generated
`server.d/cluster.yml`, Cluster Mode uses `9000`. Outside Cluster Mode it uses
`8443`.

Maps merge recursively by key. A higher-layer scalar or list replaces the
lower-layer value as a whole; lists are not appended. The exception is the
named provider lists `server.auth.oidc.providers`,
`server.auth.ldap.providers`, and `server.auth.saml.providers`: entries merge
by `name`, allowing `secrets.yml` to add provider credentials without
repeating the provider definition.

## Missing, empty, and invalid values

Missing or `null` values do not set a key. Empty values (`""`, `[]`, `{}`)
also fall through to the next lower layer, except where a setting defines an
empty value as meaningful. Empty `web.cors` disables CORS;
`web.security.keyservers: []` disables keyserver publication;
`server.ssl.letsencrypt.domains: []` uses the resolved FQDN and `DOMAIN`
values; empty `server.branding.logo`, `server.branding.favicon`, and
`server.seo.og_image` use the embedded image; empty contact email values follow
their documented fallback chain; an empty `web.announcements` list displays no
banners; and empty `server.update.cli_min_version` and
`server.update.agent_min_version` values mean no minimum version is enforced.
Invalid values are ignored with one warning naming the file, line, and key;
the next lower layer applies. A malformed file is skipped at startup;
while running, its last good copy remains active. Invalid configuration values
normally do not stop startup. A rejected database URL instead starts the server
in maintenance mode without substituting another database.

An invalid non-empty `server.token` is preserved and disables operator-token
authentication; health reports `server_token_invalid` and startup logs the key
name without the token value. Remove only `server.token` from `secrets.yml` and
restart to generate a replacement. If `secrets.yml` cannot be parsed, Caslink
does not replace it or generate credentials from it. The server starts with
those secrets unavailable, refuses operator-token authentication, reports
`secrets_unreadable` in every health format, and logs the file and parser line
without secret values. Repair the file and restart (or let the running server's
configuration watcher load the corrected file).

## Where changes are saved

The admin panel, CLI, setup flow, and API save each setting to the file that
currently supplies it. When only a built-in default supplies a setting, it is
saved to `server.yml`. Credentials are always saved to `secrets.yml`. Shared
settings in Cluster Mode are saved to the database and distributed through
`server.d/cluster.yml`. Writes preserve the rest of the file, key order, and
comments and replace it atomically. A read-only source file causes the change
to fail with an error naming that file; settings are never silently moved to a
different file. Environment and flag values are read-only and identify their
source.

## Environment Variables

Every-start variables are never written to configuration files. Flags take
precedence when available.

| Variable | Effect |
|----------|--------|
| `NO_COLOR`, `TERM` | Control terminal color and emoji output. |
| `DOMAIN` | Supplies the public hostname list. Each entry drops an `http://` or `https://` prefix, path, query, fragment, port, and trailing dot, then lowercases; invalid schemes and user information are rejected, and duplicates collapse. |
| `HOSTNAME` | Operating-system or container-provided hostname fallback after `os.Hostname()`; never set by or stored for this app. |
| `PORT`, `LISTEN` | Override listener port and address. |
| `MODE`, `DEBUG` | Select the run mode and debug flag. |
| `PID_FILE` | Selects the PID file path. |
| `TZ` | Sets the process timezone. |
| `CONFIG_DIR`, `DATA_DIR`, `LOG_DIR`, `CACHE_DIR`, `BACKUP_DIR`, `DATABASE_DIR` | Select application directories. |
| `CASLINK_OUTPUT_COLOR`, `CASLINK_OUTPUT_EMOJI` | Set terminal display preferences. |

Init-only variables seed configuration on first run and are ignored on later
starts. `DB_TYPE` takes precedence over the deprecated `DATABASE_DRIVER`
alias. A connection URL takes precedence over all corresponding separate
settings and emits one warning naming ignored variables. `CLUSTER_API_KEY` and
`CLUSTER_API_SERVER` are read on each start only until the node joins a cluster.

| Variables | Seeds |
|-----------|-------|
| `APPLICATION_NAME`, `APPLICATION_TAGLINE` | Application title and tagline. |
| `DATABASE_URL` or `DB_TYPE`, `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_TOKEN` | Database connection; credentials are stored in `secrets.yml`. |
| `CACHE_URL` or `CACHE_TYPE`, `CACHE_HOST`, `CACHE_PORT`, `CACHE_DB`, `CACHE_USER`, `CACHE_PASSWORD` | Cache connection; credentials are stored in `secrets.yml`. Without `CACHE_TYPE`, a host selects Valkey. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_TLS`, `SMTP_FROM_NAME`, `SMTP_FROM_EMAIL` | Email delivery settings; the password is stored in `secrets.yml`. |
| `I2P_ENABLED` | Initial I2P setting; `--i2p` remains an every-start flag. |
| `CLUSTER_API_KEY`, `CLUSTER_API_SERVER` | Automated cluster join until the node joins. |

## Cluster Mode

Listener, hostname, mode, API version, base URL, daemonization, PID file,
debug settings, database, cache, SSL, trusted-proxy, and cluster settings are
node-local, except `server.cluster.prune_after`, which is shared. Other
settings are shared through the database and each node's generated
`server.d/cluster.yml`. Hand-written
`server.yml` and drop-ins are not synchronized. A local value for a shared key
is shadowed by the generated cluster file and has no effect. Credentials sync
separately through the encrypted secrets synchronization.

Every key in `secrets.yml` is shared through the encrypted `srv_secrets` table,
except `server.security.encryption_key`, which is delivered to joining nodes
only in the encrypted join payload and follows the separate key-rotation flow.
Each node checks the shared configuration version every five seconds and
atomically rewrites its own `secrets.yml` with mode `0600`, preserving comments.
Admin, CLI, and API changes are written to the shared table; a hand edit is
detected and uploaded by that node. Each change is audited by key and node,
never by value. A joining node reads the non-key secrets from `srv_secrets`.

## Upgrading

When `server.d/` does not exist and the legacy `yaml.d/` directory does, the
server renames `yaml.d/` to `server.d/` once without changing its files. If
both directories exist, `server.d/` is used and `yaml.d/` is ignored with one
warning per start. If the configuration directory is read-only, the server
keeps `yaml.d/`, reads it as `server.d/`, and logs one warning per start.
Legacy setting names are renamed in place and a byte-for-byte `.bak` copy is
kept beside the changed file. An unwritable legacy file remains usable for
that start under the canonical key name, with one warning; it is never
rewritten through a different file.

The server never moves a setting between configuration files. The exception
is a credential found in `server.yml` or a drop-in: it is moved to
`secrets.yml` at startup. Legacy key renames happen in place in the file
where the key was found.

## Configuration Reference

The sections below describe configuration keys, environment variables, and
the files that own them. Changes take effect immediately where supported;
database and other restart-required settings need a service restart.
Empty values have meaning only where specified: an empty TLS domains list
uses the resolved hostnames; empty branding image URLs use embedded defaults;
empty general contact addresses fall back to the administrator address; and
empty minimum-version settings disable the minimum-version check. Empty values
for all other keys fall through to the next lower configuration layer.

### Public health and well-known settings

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.healthz.root.enabled` | Boolean | `false` | No | Mount the optional root `/healthz` alias to the canonical `/server/healthz` handler. |

There are no well-known configuration keys. Well-known entries are generated
from their documented inputs, including `web.security.*` and
`server.contact.security.email`; operator files under
`{data_dir}/web/.well-known/` can override generated entries.

### General server and web settings

This catalog covers non-secret server and web settings. Database, cache,
credential, and provider settings are documented in their own sections.
Settings take effect on reload unless the Restart column says **Yes**. The
restart-required set is `server.port`, `server.address`, the TLS listener
keys under `server.ssl` (`enabled`, `cert`, `key`, `min_version`),
`config.dir`, `data.dir`, `cache.dir`, `log.dir`, `backup.dir`,
`server.daemonize`, `server.pid`, `log.audit.group`, and `log.audit.file`;
`server.ssl.letsencrypt.*` remains hot-reloadable.

### Runtime directories

These paths are resolved and prepared at startup. A changed path takes effect
after the next service restart. Flags and their matching environment variables
take precedence; `config.dir` locates the configuration files and is supplied
only by `--config` or `CONFIG_DIR`.

| Key | Type | Built-in default | Restart | Meaning |
|-----|------|-----------------|---------|---------|
| `config.dir` | Directory path | `{config_dir}` | Yes | Configuration directory; its value is informational in configuration files because the directory must be resolved before those files can be read. |
| `data.dir` | Directory path | `{data_dir}` | Yes | Application data directory. |
| `cache.dir` | Directory path | `{cache_dir}` | Yes | Application cache directory. |
| `log.dir` | Directory path | `{log_dir}` | Yes | Application log directory. |
| `backup.dir` | Directory path | `{backup_dir}` | Yes | Backup archive directory. |

| Key | Type | Built-in default | Restart | Meaning |
|-----|------|-----------------|---------|---------|
| `server.port` | Integer or `HTTP,HTTPS` string | Application container: `80`; elsewhere: auto-selected and persisted from `64000`–`64999` | Yes | HTTP listener port, optionally followed by its HTTPS port. |
| `server.address` | String | `[::]` | Yes | Listener bind address. |
| `server.mode` | Enum | `production` | No | Select production, development, or explicitly opted-in debug behavior. |
| `server.fqdn` | Hostname | Detected hostname | No | Hostname recorded for operator reference; it is not a public URL source. Set `DOMAIN` to configure the public host. |
| `server.baseurl` | URL path | `/` | No | Mount the application below a domain root. |
| `server.api_version` | String | `v1` | No | Version segment used by versioned API routes. |
| `server.admin_path` | String | `administration` | No | URL segment for Server Admin pages. |
| `server.daemonize` | Boolean | `false` | Yes | Detach the server from its controlling terminal. |
| `server.pid` | Boolean | `true` | Yes | Create and check the service PID file. |
| `server.url_detection.learning` | Boolean | `true` | No | Learn public URL origins from trusted requests. |
| `server.url_detection.min_samples` | Integer | `3` | No | Samples required before accepting a learned origin. |
| `server.url_detection.sample_window` | Duration | `5m` | No | Time window for origin-learning samples. |
| `server.url_detection.log_changes` | Boolean | `true` | No | Log changes to the detected public origin. |
| `server.url_detection.live_reload` | Boolean | `true` | No | Apply learned-origin changes without restart. |
| `server.public_origin` | Origin | (empty) | No | Fixed origin for activation links and an own-origin trust entry; it must be an absolute origin without credentials, query, fragment, or path. Empty uses the first valid `DOMAIN` host and the PART 8 scheme order. A trusted proxy's last reported scheme is stored in `learned_origins` and survives restarts; with no HTTPS listener, public origin, or HTTPS proxy observation, links use HTTP and the URL settings page shows a notice. |
| `log.audit.enabled` | Boolean | `true` | No | Enable the audit log. |
| `log.audit.file` | Filename | `audit.log` | Yes | Audit log filename under the log directory; changing it requires restart. |
| `log.audit.type` | Enum | `json` | No | Audit record format. |
| `log.audit.rotate` | Enum | `daily` | No | Audit log rotation interval. |
| `log.audit.keep` | String | `none` | No | Audit archive retention policy. |
| `log.audit.compress` | Boolean | `false` | No | Compress rotated audit archives. |
| `log.audit.group` | Group name | Empty | Yes | Optional group for system-mode audit log access; ignored in user mode. |
| `log.audit.events.{authentication,configuration,security,tokens,users,backup,server,cluster}` | Boolean map | `true` | No | Select audit event families to record. |
| `log.audit.events.token_usage` | Boolean | `false` | No | Record token usage events. |
| `log.audit.mask_usernames` | Boolean | `false` | No | Mask usernames in audit records. |
| `log.audit.include_user_agent` | Boolean | `true` | No | Include the request user agent in audit records. |
| `log.level` | Enum | Empty (production `info`; development/debug `debug`) | No | Set the global log level; an explicit value overrides the mode. |
| `log.defaults.{custom,rotate,keep}` | String fields | Empty, `weekly,50MB`, `none` | No | Set shared log defaults inherited by each log kind. |
| `log.{access,server,error,security,debug}.file` | Filename | `access.log`, `server.log`, `error.log`, `security.log`, `debug.log` | No | Select each local log file name under the log directory. |
| `log.access.type` | Enum | `apache` | No | Format access records as `apache`, `nginx`, `json`, or `custom`. |
| `log.{server,error}.type` | Enum | `text` | No | Format application or error records as `text` or `json`. |
| `log.security.type` | Enum | `fail2ban` | No | Format security events as `fail2ban`, `syslog`, `cef`, `json`, or `text`. |
| `log.debug.{enabled,type}` | Boolean and enum | `false`, `text` | No | Enable the troubleshooting log and select `text` or `json` format. |
| `log.access.rotate` | Rotation policy | `monthly` | No | Rotate the access log monthly. |
| `log.{server,error,security,debug}.rotate` | Rotation policy | `weekly,50MB` (inherited) | No | Rotate the selected log weekly or at the configured size limit. |
| `log.{access,server,error,audit,security,debug}.keep` | Retention policy | `none` (inherited) | No | Set retention for rotated log archives; `none` deletes archives on rotation. |
| `server.maintenance.self_healing.retry_interval` | Duration | `30s` | No | Delay between automatic recovery attempts. |
| `server.maintenance.self_healing.max_attempts` | Integer | `0` (unlimited) | No | Maximum automatic recovery attempts. |
| `server.maintenance.cleanup.disk_threshold` | Percentage | `90` | No | Skip backup work when disk usage exceeds this percentage. |
| `server.maintenance.cleanup.log_retention_days` | Integer | `7` | No | Retain rotated non-audit log archives for this many days. |
| `server.maintenance.notify.{on_enter,on_exit}` | Boolean map | `true` | No | Send configured notices when maintenance mode starts or ends. |
| `server.branding.title` | String | `Caslink` | No | Site and application title. |
| `server.branding.tagline`, `server.branding.description` | String | Empty | No | Short and long descriptions of the application. |
| `server.branding.logo`, `server.branding.favicon` | URL, data URI, or asset path | Empty (embedded image) | No | Branding images used by server-rendered pages. |
| `server.branding.content.{header,about,privacy,footer,terms}.format` | Enum | Empty (built-in format) | No | Select the format for an operator-authored content extension. |
| `server.branding.content.{header,about,privacy,footer,terms}.body` | String or language map | Empty | No | Provide localized or shared operator-authored page content. |
| `server.seo.keywords` | String list | Empty | No | Supply public-page meta keywords. |
| `server.contact.{admin,security,general}.email` | Email address | Role-specific address derived from the detected hostname | No | Set the recipient for administrative, security, or general contact. |
| `server.contact.abuse.email`, `server.contact.dpo.{name,email}` | String | Empty | No | Set abuse and data-protection contact details. |
| `server.ssl.enabled` | Boolean | `false` | Yes | Enable the HTTPS listener; startup requires a valid matching certificate unless Let's Encrypt issuance is enabled. |
| `server.ssl.cert` | File path | Empty | Yes | TLS certificate path. |
| `server.ssl.min_version` | Enum | `TLS1.2` | Yes | Minimum TLS protocol version. |
| `server.ssl.letsencrypt.enabled` | Boolean | `false` | No | Enable automatic certificate issuance and renewal. |
| `server.ssl.letsencrypt.email` | Email address | Address derived from the detected hostname | No | ACME account contact address. |
| `server.ssl.letsencrypt.challenge` | Enum | `http-01` | No | Select the ACME validation method. |
| `server.ssl.letsencrypt.staging` | Boolean | `false` | No | Use the ACME staging service. |
| `server.ssl.letsencrypt.dns_provider` | Provider ID | Empty | No | Select the lego DNS-01 provider. |
| `server.ssl.letsencrypt.domains` | Hostname list | Empty (resolved hostnames) | No | Limit certificate issuance to the listed hostnames. |
| `server.rate_limit.read.{requests,window}` | Integer pair | `120`, `60` seconds | No | Sliding-window budget for read requests. |
| `server.rate_limit.write.{requests,window}` | Integer pair | `10`, `60` seconds | No | Sliding-window budget for write requests. |
| `server.rate_limit.health.{requests,window}` | Integer pair | `120`, `60` seconds | No | Sliding-window budget for health requests. |
| `server.rate_limit.strict.{requests,window}` | Integer pair | `10`, `900` seconds | No | Sliding-window budget for strict request classes. |
| `server.rate_limit.auth_failures.{requests,window,prefix_requests,global_requests}` | Integer fields | `5`, `900`, `20`, `1000` | No | Bound failed-authentication attempts by account prefix and globally. |
| `server.rate_limit.file_upload.{requests,window}` | Integer pair | `10`, `3600` seconds | No | Sliding-window budget for file uploads. |
| `server.rate_limit.global_burst` | Integer | `240` | No | Absolute request ceiling across endpoint types for one client identity: per IP when anonymous, per token when authenticated. |
| `server.rate_limit.auth.{login,password_reset,registration}.{requests,window}` | Integer pairs | `5/900`, `3/3600`, `5/3600` seconds | No | Set request budgets for login, reset, and registration. |
| `server.limits.max_body_size` | Size | `10MB` | No | Maximum accepted HTTP request body. |
| `server.limits.{read_timeout,write_timeout,idle_timeout}` | Integer seconds | `30`, `30`, `120` | No | Set HTTP server read, write, and idle timeouts. |
| `server.compression.enabled` | Boolean | `true` | No | Enable HTTP response compression. |
| `server.compression.level` | Integer | `6` | No | Compression level from 1 through 9. |
| `server.compression.types` | MIME type list | HTML, CSS, JavaScript, JSON, and SVG | No | Select response content types to compress. |
| `server.trusted_proxies.additional` | IP, CIDR, or hostname list | Empty | No | Add trusted reverse proxies. |
| `server.trusted_proxies.client_ip_header` | String | `auto` | No | Select the trusted client-IP header policy. |
| `server.session.admin.cookie_name`, `server.session.user.cookie_name` | Cookie name | `admin_session`, `user_session` | No | Name the Server Admin and user session cookies. |
| `server.session.admin.max_age`, `server.session.user.max_age` | Integer seconds | `2592000`, `604800` | No | Set absolute session lifetimes (30 days and 7 days). |
| `server.session.admin.idle_timeout`, `server.session.user.idle_timeout` | Integer seconds | `86400` | No | Expire sessions after 24 hours of inactivity. |
| `server.session.extend_on_activity` | Boolean | `true` | No | Extend a session on qualifying activity. |
| `server.session.secure` | Enum | `auto` | No | Select the Secure-cookie policy. |
| `server.session.http_only` | Boolean | `true` | No | Prevent JavaScript from reading session cookies. |
| `server.session.same_site` | Enum | `strict` | No | Set the cookie SameSite policy. |
| `server.session.timeout` | Duration | `24h` | No | Set the shared session timeout. |
| `server.csrf.enabled` | Boolean | `true` | No | Enable CSRF checks on server-rendered actions. |
| `server.csrf.secure` | Enum | `auto` | No | Select the CSRF-cookie Secure policy. |
| `server.csrf.exempt_paths` | Path list | Empty | No | List explicitly exempt CSRF paths. |
| `server.i18n.default_language` | Language code | `en` | No | Set the fallback interface language. |
| `server.i18n.supported` | Language-code list | `en` | No | Select languages enabled for the interface. |
| `server.tracking.{type,id,url}` | String fields | Empty | No | Configure an analytics provider; tracking is opt-in and inactive until `type` is set. |
| `scheduler.timezone` | IANA timezone | `America/New_York` | No | Evaluate scheduled tasks in this timezone. |
| `scheduler.catch_up_window` | Duration | `1h` | No | Run a missed task at startup only when its scheduled time is within this window. |
| `scheduler.{id}.schedule` | Cron or `@every` interval | Per-task schedule in the built-in task list | No | Set the schedule for a built-in scheduled task. |
| `scheduler.{id}.enabled` | Boolean | `true` for skippable tasks | No | Enable a skippable task; required tasks cannot be disabled. |
| `scheduler.{id}.retry_on_fail` | Boolean | Task-specific | No | Enable bounded retry after a task failure. |
| `scheduler.{id}.retry_delay` | Duration | `5m` | No | Set the initial delay between retries when `retry_on_fail` is enabled; retries use exponential backoff. |
| `scheduler.{id}.timeout` | Duration | `1h` | No | Bound one task run; the cluster lock lease is twice this timeout, with a 10-minute minimum. |
| `server.update.branch` | Enum | `stable` | No | Select `stable`, `beta`, or `devel` updates. |
| `server.update.auto_install` | Boolean | `false` | No | Install eligible scheduled updates automatically where supported. |
| `server.update.defer_days` | Integer days | `0` | No | Delay scheduled stable and beta updates. |
| `server.update.cli_min_version`, `server.update.agent_min_version` | Version string | Empty (no minimum) | No | Set minimum companion-binary versions advertised by autodiscover. |
| `server.security.password.min_length` | Integer | `8` | No | Set the minimum password length. |
| `server.security.password.{require_uppercase,require_lowercase,require_number,require_special}` | Boolean fields | `false` | No | Require the selected password character classes. |
| `server.security.password.max_age_days`, `server.security.password.history_count` | Integer | `0` | No | Set password expiry and reuse limits; zero disables each policy. |
| `server.security.encryption_key` | Secret string | Generated 32-byte key | No | Encrypt sensitive server data at rest; stored only in `secrets.yml`. |
| `server.security.encryption_key_version` | Integer | `1` | No | Track the at-rest encryption key version; incremented when the key is rotated. |
| `server.security.account_lockout.{soft_lock_attempts,soft_lock_window,soft_lock_duration,hard_lock_attempts,hard_lock_window,hard_lock_duration,permanent_lock_attempts,permanent_lock_window}` | Integer or duration fields | `5`, `15m`, `15m`, `10`, `1h`, `1h`, `15`, `24h` | No | Configure escalating account lockout thresholds and windows. |
| `server.security.tokens.default_expiry` | Duration | `0` (none) | No | Apply a default lifetime when a token has no explicit expiry. |
| `server.security.tokens.max_expiry` | Duration | `365d` | No | Reject tokens that request a longer lifetime. |
| `server.security.tokens.rotation_reminder` | Duration | `90d` | No | Mark Server Admin tokens when they reach this age. |
| `server.security.blocklists.{enabled,auto_update,log_blocked}` | Boolean fields | `true` | No | Enable blocklist enforcement, scheduled updates, and rejection logging. |
| `server.security.blocklists.extra_sources` | Source list | Empty | No | Add operator-managed IP or domain feeds. |
| `server.security.blocklists.action` | Enum | `reject` | No | Select the action for a blocklist match. |
| `server.security.blocklists.reject_message` | Text | Empty (translated forbidden message) | No | Override the translated rejection message shown for a blocklist match. |
| `server.security.ip_blocks.history_retention_days` | Integer days | `90` | No | Retain released or expired IP-block history. |
| `server.security.reports.retention_days` | Integer days | `365` | No | Retain closed coordinated-disclosure reports. |
| `data.cve.source` | URL | `https://services.nvd.nist.gov/rest/json/cves/2.0` | No | Select the NVD API used by the daily CVE update task. |
| `data.cve.filter_by_cpe` | Boolean | `false` | No | Keep the complete NVD feed; dependency-to-CPE filtering is not enabled. |
| `data.cve.api_key` | Secret string | Empty | No | Store the NVD API key only in `secrets.yml` to raise the CVE update request limit. If found in `server.yml` or a `server.d/` drop-in, it is moved to `secrets.yml` at startup. |
| `data.trivy.enabled` | Boolean | `false` | No | Enable the optional Trivy vulnerability database update. |
| `data.trivy.source` | OCI image reference | `ghcr.io/aquasecurity/trivy-db:2` | No | Select the Trivy database OCI artifact. |
| `server.users.enabled` | Boolean | `true` | No | Enable regular-user accounts. |
| `server.users.registration.{enabled,require_email_verification,require_approval,allow_disposable_emails}` | Boolean fields | `true`, `false`, `false`, `false` | No | Control public registration, verification, approval, and disposable addresses. |
| `server.users.registration.mode` | Enum | `open` | No | Set registration policy: `open`, `invite`, `admin_only`, or `disabled`. |
| `server.users.registration.invite_expiration` | Duration enum | `7d` | No | Set user-invite lifetime (`1h`, `6h`, `24h`, `48h`, or `7d`). |
| `server.users.roles.available` | Role list | `admin`, `user` | No | Set the available regular-user roles. |
| `server.users.roles.default` | Role | `user` | No | Assign the default regular-user role. |
| `server.users.roles.permissions` | Role-to-permission map | `admin`: read/write/delete/moderate; `user`: read | No | Define permissions for regular-user roles. |
| `server.users.profile.{allow_display_name,allow_avatar,allow_bio}` | Boolean fields | `true` | No | Allow users to set the listed profile fields. |
| `server.orgs.enabled` | Boolean | `true` | No | Enable organizations. |
| `server.orgs.creation.mode` | Enum | `open` | No | Select organization creation policy. |
| `server.orgs.max_per_user` | Integer | `5` | No | Limit organizations owned by one user. |
| `server.orgs.roles` | Role list | `owner`, `admin`, `member` | No | Set organization membership roles. |
| `server.orgs.invites.expiration_days` | Integer days | `7` | No | Set organization invite lifetime (`1`, `7`, `14`, or `30`). |
| `server.orgs.tokens.{expiration_days,max_expiry_days}` | Integer days | `90`, `365` | No | Set default and maximum organization token lifetimes. |
| `server.orgs.profile.default_visibility` | Enum | `public` | No | Set default organization profile visibility. |
| `server.orgs.members.default_role` | Role | `member` | No | Set the default role for new members. |
| `server.orgs.members.{require_2fa,allow_invites}` | Boolean fields | `false`, `true` | No | Require member 2FA and allow organization invitations. |
| `server.features.custom_domains.{max_domains_per_user,max_domains_per_org}` | Integer | `5`, `20` | No | Limit custom domains per account or organization. |
| `server.features.custom_domains.{require_ssl,allow_apex,allow_subdomain}` | Boolean fields | `true` | No | Require SSL and permit apex or subdomain use. |
| `server.features.custom_domains.allow_wildcard` | Boolean | `false` | No | Permit wildcard custom domains. |
| `server.features.custom_domains.verification_ttl` | Duration | `24h` | No | Set the custom-domain verification-token lifetime. |
| `server.features.custom_domains.{reserved,blocked_patterns}` | String lists | `localhost`, `*.local`, `*.test`, `*.example`, `*.invalid`; `.*\\.(gov|mil|edu)$` | No | Reject reserved names and government, military, or education domains. |
| `server.features.totp_issuer`, `server.features.webauthn_display` | String | `Caslink` | No | Set the authenticator issuer and WebAuthn display name. |
| `server.notifications.retention_days` | Integer days | `30` | No | Retain in-app notifications for this many days. |
| `server.notifications.webui.{position,duration,warning_duration}` | String or integer fields | `top-right`, `3`, `5` | No | Set notification placement and display durations. |
| `server.notifications.email.from.{name,email}` | String | Empty | No | Set the default email sender identity. |
| `server.notifications.email.events` | Event-to-boolean map | Event-specific | No | Enable or disable each documented email notification event. |
| `server.notifications.email.smtp.{host,port,username,tls}` | String or integer fields | Empty, `587`, empty, `auto` | No | Configure SMTP connection and transport; the password is a secret and is documented separately. |
| `server.metrics.{enabled,include_system,include_runtime}` | Boolean fields | `true` | No | Enable metrics and select system/runtime collectors. |
| `server.metrics.root.enabled` | Boolean | `true` | No | Mount root metric aliases. |
| `server.metrics.auth.allow_unauthenticated` | Boolean | `false` | No | Allow unauthenticated metrics access on a trusted network. |
| `server.metrics.loki.{max_entries,max_age}` | Integer or duration | `1000`, `1h` | No | Bound Loki-compatible log query results. |
| `server.metrics.{duration_buckets,size_buckets}` | Number lists | Built-in histogram buckets | No | Set histogram buckets for request durations and sizes. |
| `server.geoip.{deny_countries,allow_countries}` | Country-code lists | Empty | No | Select country allow and deny rules. |
| `server.geoip.{unknown_behavior,tor_behavior}` | Enum | `allow` | No | Choose behavior for unknown locations and Tor traffic. |
| `server.geoip.{content_restrictions,presets}` | String-list maps | Empty | No | Configure content restrictions by country and named preset. |
| `server.tor.binary`, `server.tor.contact_email` | Path or string | Empty (auto-detect binary) | No | Select the Tor executable and optional contact address. |
| `server.tor.expose` | Boolean | `false` | No | Publish the onion address on public surfaces. |
| `server.tor.startup_timeout` | Integer seconds | `60` | No | Bound Tor startup. |
| `server.tor.{use_network,allow_user_preference}` | Boolean fields | `false`, `true` | No | Configure outbound Tor routing and user preference controls. |
| `server.tor.{max_circuits,circuit_timeout,bootstrap_timeout,max_streams_per_circuit,num_intro_points,virtual_port}` | Integer | `32`, `60`, `180`, `100`, `3`, `80` | No | Set Tor circuit, bootstrap, stream, introduction-point, and virtual-port limits. |
| `server.tor.{safe_logging,close_circuit_on_stream_limit}` | Boolean fields | `true` | No | Scrub Tor logs and close circuits at the stream limit. |
| `server.tor.{bandwidth_rate,bandwidth_burst,max_monthly_bandwidth}` | Size strings | `1 MB`, `2 MB`, `100 GB` | No | Limit Tor bandwidth rate, burst, and monthly use. |
| `server.i2p.enabled` | Boolean | `false` outside application containers; `true` inside | No | Enable the I2P eepsite. |
| `server.i2p.expose` | Boolean | `false` | No | Publish the I2P address on public surfaces. |
| `server.i2p.binary` | File path | Empty (auto-detect executable) | No | Select the `i2pd` executable. |
| `server.i2p.sam_address` | Host and port | `127.0.0.1:7656` | No | Set the I2P SAM bridge address. |
| `server.i2p.{virtual_port,inbound_length,outbound_length,inbound_quantity,outbound_quantity,signature_type,bootstrap_timeout}` | Integer | `80`, `3`, `3`, `5`, `5`, `7`, `300` | No | Configure I2P tunnel and bootstrap parameters. |
| `server.backup.encryption.enabled` | Boolean | `false` | No | Indicate that an encrypted-backup password is configured; the password itself is secret. |
| `server.backup.retention.{max_backups,keep_weekly,keep_monthly,keep_yearly,max_total_size}` | Integer or size | `1`, `0`, `0`, `0`, `10%` | No | Set backup retention count and total-size cap. |
| `server.restore.{max_archive_size,max_expanded_size,max_files,max_path_length}` | Size strings or integers | `20GB`, `50GB`, `1000000`, `4096` | No | Bound archive size, expansion, file count, and path length during restore. |
| `server.compliance.{gdpr,ccpa,hipaa,soc2,pci_dss,iso27001,fedramp,lgpd,pipeda,appi,pdpa}` | Boolean fields | `false` | No | Enable named compliance baselines; the strictest enabled baseline applies. |
| `server.privacy.hash_report_ips` | Boolean | `true` | No | Hash IP addresses stored with user reports. |
| `server.privacy.data.{sold,stored_on_server}` | Boolean fields | `false`, `true` | No | Declare data-sale and server-storage policy for privacy notices. |
| `server.privacy.data.sharing` | Sharing-rule list | Built-in analytics, email, and user-initiated disclosures | No | Describe the conditions and data shared with third parties. |
| `server.privacy.cookies.{essential,preferences,analytics}` | Cookie-category objects | Enabled with built-in descriptions | No | Describe essential, preference, and analytics cookie categories. |
| `server.privacy.retention.{period,export_available,deletion_available}` | String and Boolean fields | Built-in retention statement, `true`, `true` | No | Publish retention, export, and deletion information. |
| `server.privacy.third_party.services` | Service list | Empty | No | List third-party services, purpose, data sent, and policy URL. |
| `server.privacy.consent.{message,message_if_sold,policy.{text,url,version},buttons.{decline,accept},position,show_preferences,preferences_text,show_until_acknowledged}` | String or Boolean fields | Built-in consent copy; policy `Privacy Policy`, `/server/privacy`, version `1`; buttons `Decline` and `I Agree`; `bottom`; enabled | No | Configure consent-banner text, privacy-policy link and version, button labels, position, preferences link, and display behavior. |
| `server.pages.contact.{enabled,captcha,captcha_site_key,success_message}` | Boolean or string fields | `true`, `simple`, empty, built-in success text | No | Configure the public contact form and its CAPTCHA presentation. |
| `server.pages.contact.captcha_secret_key` | Secret string | Empty | No | Store the reCAPTCHA or hCaptcha secret in `secrets.yml`; ignored for the built-in simple challenge. |
| `server.pages.contact.antispam.{honeypot,min_fill_seconds,max_age_seconds,per_ip,per_email,global,window}` | Boolean, integer, or duration fields | `true`, `3`, `43200`, `5`, `3`, `60`, `1h` | No | Configure the hidden-field check, form-token lifetime, and per-IP, per-email, and global submission limits. |
| `server.pages.contact.antispam.{max_links,reject_markup,blocked_words,blocked_email_domains}` | Integer, Boolean, or string-list fields | `10`, `true`, empty, empty | No | Limit links and reject markup, selected message terms, or sender email domains. |
| `server.pages.contact.antispam.{strikes,ban_hours,review_min_seconds,review_max_seconds,duplicate_window_hours}` | Integer fields | `3`, `24`, `2`, `900`, `24` | No | Configure strike bans, review-token timing, and duplicate-submission detection. |
| `server.pages.help.content`, `server.pages.help.mcp` | Markdown strings | Empty | No | Supply the localized help-page content and project MCP description. |
| `server.cluster.{node_id,display_name,public_url}` | String fields | Generated identity values | No | Identify this node in the cluster. |
| `server.cluster.prune_after` | Duration (`m`, `h`, or `d`) or `0` | `1h` | No | Shared cluster setting; remove nodes that stop heartbeating after this duration. Values below `1m` or invalid values use `1h`; `0` disables automatic pruning. |
| `web.ui.theme` | Enum | `dark` | No | Set the default UI theme (`dark`, `light`, or `auto`). |
| `web.ui.accent` | Color | Empty | No | Set the optional accent color. |
| `web.cors` | Origin configuration | Empty (same-origin) | No | Configure cross-origin access; empty disables CORS. |
| `web.security.keyservers` | URL list | Empty | No | Publish to the listed public keyservers; empty publishes nowhere. |

The privacy page's collection, usage, and security text is built into caslink
and is not configurable under `server.privacy`. Operators can add project
specific text through `server.branding.content.privacy`.
| `web.security.policy` | Markdown string, at most 65,536 bytes | Empty (built-in disclosure policy) | No | Replace the full public disclosure policy. Empty or whitespace resets to the localized built-in policy. Edit at `/server/{admin_path}/security/policy`; the setting is shared, database-backed, replicated across the cluster, and written to `server.yml`. `{app_name}` and `{fqdn}` placeholders are expanded on public page and API responses. |
| `web.headers.honor_sec_gpc` | Boolean | `true` | No | Honor the Global Privacy Control signal. |
| `web.headers.honor_dnt` | Boolean | `false` | No | Honor the Do Not Track signal. |
| `web.csp.reports_sample_rate` | Number | `1` | No | Sample CSP reports from 0 (none) through 1 (all). |
| `web.reports.{rate_limit_per_minute,rate_limit_per_ip_burst}` | Integer pair | `60`, `10` | No | Limit browser security-report intake globally and per IP. |
| `web.announcements.enabled` | Boolean | `true` | No | Display scheduled service announcements. |
| `web.announcements.messages` | Announcement list | Empty (no banners) | No | Define announcements with `id`, `type`, `title`, `message`, `start`, `end`, and `dismissible`. |
| `web.llms.include_endpoints` | Boolean | `true` | No | Include endpoint inventory in generated `llms.txt`. |
| `web.llms.include_schemas` | Boolean | `false` | No | Include API schemas in generated `llms.txt`. |
| `web.llms.custom_sections` | Section list | Empty | No | Add operator-authored Markdown sections to `llms.txt`. |
| `caslink.url.{min_random_length,max_custom_length,default_expiration,allow_anonymous_creation,allow_custom_codes,per_user_limit,per_org_limit,reserved_words}` | Integer, duration, Boolean, or string-list fields | `6`, `50`, `never`, `true`, `true`, `0`, `0`, built-in reserved routes | No | Configure guest link creation, short-code length, expiration, custom codes, quotas, and reserved paths. Guest creation is enabled on a fresh installation. |
| `caslink.analytics.{enabled,enable_geolocation,anonymize_ips,retention_days}` | Boolean or integer fields | `true`, `true`, `true`, `365` | No | Configure link analytics, geolocation, IP anonymization, and retention. |
| `caslink.qr.{default_size,max_size,default_format,error_correction}` | Integer or enum fields | `256`, `2048`, `png`, `medium` | No | Set QR output size, format, and error-correction level. |

### External identity providers

OIDC, LDAP, and SAML settings are hot-reloaded when saved through the admin
panel. Provider lists are keyed by `name`. The family switch and a provider's
`enabled` switch must both be on. Credential values are write-only and live in
`secrets.yml`; the tables show their presence as a secret, never a value.

#### OIDC

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.auth.oidc.enabled` | Boolean | `false` | No | Enable OIDC providers as a family. |
| `server.auth.oidc.providers` | Provider list | Empty | No | Named OIDC provider definitions. |
| `server.auth.oidc.providers[].name` | String | Required | No | Stable lowercase provider slug used in login routes. |
| `server.auth.oidc.providers[].enabled` | Boolean | `true` | No | Enable this provider when the family is enabled. |
| `server.auth.oidc.providers[].display_name` | String | Empty | No | Label shown on the sign-in page. |
| `server.auth.oidc.providers[].issuer` | URL | Required | No | OIDC issuer used for discovery and token validation. |
| `server.auth.oidc.providers[].client_id` | String | Required | No | Client identifier registered with the identity provider. |
| `server.auth.oidc.providers[].client_secret` | Secret string | Empty | No | Client credential stored encrypted in `secrets.yml`. |
| `server.auth.oidc.providers[].scopes` | String list | `openid`, `profile`, `email`, `groups` | No | Requested identity and group claims. |
| `server.auth.oidc.providers[].auto_register` | Boolean | `false` | No | Create a regular-user account on first login when multi-user is enabled. |
| `server.auth.oidc.providers[].claims_mapping.{username,email,name,groups}` | String | `preferred_username`, `email`, `name`, `groups` | No | Map token claims to account fields and groups. |
| `server.auth.oidc.providers[].username_resolution.mode` | Enum | `prompt_on_first_login` | No | Resolve new-account username conflicts by prompting or rejecting. |
| `server.auth.oidc.providers[].username_resolution.allow_custom_on_first_login` | Boolean | `true` | No | Allow a new account to select a username during first login. |
| `server.auth.oidc.providers[].admin_groups` | String list | Empty | No | Groups that grant Server Admin access; no external group grants admin by default. |
| `server.auth.oidc.providers[].role_mapping.{admin,moderator,user}` | String lists | Empty | No | Map groups to regular-user roles; no groups are mapped by default and the highest matching role wins. |
| `server.auth.oidc.providers[].pkce` | Boolean | `true` (required) | No | Require S256 PKCE for authorization-code login. |
| `server.auth.oidc.providers[].use_state` | Boolean | `true` (required) | No | Require per-request state for CSRF protection. |
| `server.auth.oidc.providers[].use_nonce` | Boolean | `true` (required) | No | Require per-request nonce for replay protection. |
| `server.auth.oidc.providers[].discovery_cache_ttl` | Duration | `1h` | No | Cache issuer discovery metadata. |
| `server.auth.oidc.providers[].clock_skew` | Duration | `2m` | No | Allowed clock skew when validating ID-token times. |
| `server.auth.oidc.providers[].token_refresh_interval` | Duration | `15m` | No | Refresh cadence for long-lived sessions; `0` disables refresh. |
| `server.auth.oidc.providers[].rp_initiated_logout` | Boolean | `true` | No | End the IdP session on local logout when supported. |
| `server.auth.oidc.providers[].backchannel_logout` | Boolean | `false` | No | Enable the OIDC back-channel logout receiver. |
| `server.auth.oidc.providers[].revoke_sessions_on_delete` | Boolean | `true` | No | Revoke this provider's active sessions when it is removed. |

#### LDAP

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.auth.ldap.enabled` | Boolean | `false` | No | Enable LDAP providers as a family. |
| `server.auth.ldap.providers` | Provider list | Empty | No | Named LDAP provider definitions. |
| `server.auth.ldap.providers[].name` | String | Required | No | Stable lowercase provider slug used in login routes. |
| `server.auth.ldap.providers[].enabled` | Boolean | `true` | No | Enable this provider when the family is enabled. |
| `server.auth.ldap.providers[].display_name` | String | Empty | No | Label shown on the sign-in page. |
| `server.auth.ldap.providers[].server` | URL | Required | No | LDAP or LDAPS server address. |
| `server.auth.ldap.providers[].bind_dn` | String | Empty | No | Service-account DN used for directory searches. |
| `server.auth.ldap.providers[].bind_password` | Secret string | Empty | No | Bind credential stored encrypted in `secrets.yml`. |
| `server.auth.ldap.providers[].base_dn` | String | Required | No | Directory subtree searched for users. |
| `server.auth.ldap.providers[].user_filter` | LDAP filter | Required | No | Search filter containing the `{username}` substitution. |
| `server.auth.ldap.providers[].auto_register` | Boolean | `false` | No | Create a regular-user account on first login when multi-user is enabled. |
| `server.auth.ldap.providers[].attributes.{username,email,name,groups}` | String | `uid`, `mail`, `cn`, `memberOf` | No | Map directory attributes to account fields and groups. |
| `server.auth.ldap.providers[].attributes.unique_id` | String | `entryUUID` | No | Immutable LDAP entry attribute stored as `external_id`; use the directory's stable identifier (for example, `objectGUID` for Active Directory). Binary `objectGUID` values are normalized to lowercase UUIDs, and missing values fail authentication as a provider configuration error. |
| `server.auth.ldap.providers[].username_resolution.mode` | Enum | `prompt_on_first_login` | No | Resolve new-account username conflicts by prompting or rejecting. |
| `server.auth.ldap.providers[].username_resolution.allow_custom_on_first_login` | Boolean | `true` | No | Allow a new account to select a username during first login. |
| `server.auth.ldap.providers[].admin_groups` | String list | Empty | No | Directory group DNs that grant Server Admin access; none are mapped by default. |
| `server.auth.ldap.providers[].role_mapping.{admin,moderator,user}` | String lists | Empty | No | Map directory groups to regular-user roles; no groups are mapped by default and the highest matching role wins. |
| `server.auth.ldap.providers[].tls_mode` | Enum | `starttls` | No | Transport mode: `ldaps`, `starttls`, or `none` (local only for plaintext). |
| `server.auth.ldap.providers[].tls_verify` | Boolean | `true` | No | Verify the directory server certificate. |
| `server.auth.ldap.providers[].connect_timeout` | Duration | `5s` | No | Connection-establishment timeout. |
| `server.auth.ldap.providers[].request_timeout` | Duration | `10s` | No | Bind and search request timeout. |
| `server.auth.ldap.providers[].pool.max_conns` | Integer | `10` | No | Maximum service-account connections in the pool. |
| `server.auth.ldap.providers[].pool.max_idle` | Integer | `5` | No | Maximum idle connections kept in the pool. |
| `server.auth.ldap.providers[].pool.reconnect` | Boolean | `true` | No | Retry against the next server after connection failure. |
| `server.auth.ldap.providers[].failover_servers` | URL list | Empty | No | Additional directory servers tried in order. |
| `server.auth.ldap.providers[].follow_referrals` | Boolean | `false` | No | Follow LDAP referrals returned by the directory. |
| `server.auth.ldap.providers[].page_size` | Integer | `500` | No | Maximum entries per paged LDAP search response. |
| `server.auth.ldap.providers[].nested_groups` | Boolean | `false` | No | Resolve nested group memberships where supported. |
| `server.auth.ldap.providers[].bind_failure_backoff` | Duration | `30s` | No | Backoff window after a service-account bind failure. |

#### SAML

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.auth.saml.enabled` | Boolean | `false` | No | Enable SAML providers as a family. |
| `server.auth.saml.providers` | Provider list | Empty | No | Named SAML provider definitions. |
| `server.auth.saml.providers[].name` | String | Required | No | Stable lowercase provider slug used in login routes. |
| `server.auth.saml.providers[].enabled` | Boolean | `true` | No | Enable this provider when the family is enabled. |
| `server.auth.saml.providers[].display_name` | String | Empty | No | Label shown on the sign-in page. |
| `server.auth.saml.providers[].idp_metadata_url` | URL | One of metadata URL or XML is required | No | URL from which IdP metadata is fetched. |
| `server.auth.saml.providers[].idp_metadata_xml` | XML string | One of metadata URL or XML is required | No | Inline IdP metadata; mutually exclusive with the URL. |
| `server.auth.saml.providers[].sp_entity_id` | URL | FQDN-derived | No | Service-provider entity identifier advertised to the IdP. |
| `server.auth.saml.providers[].acs_url` | URL | FQDN-derived | No | Assertion Consumer Service endpoint. |
| `server.auth.saml.providers[].auto_register` | Boolean | `false` | No | Create a regular-user account on first login when multi-user is enabled. |
| `server.auth.saml.providers[].attribute_mapping.{username,email,name,groups}` | String | SAML standard attributes | No | Map assertion attributes to account fields and groups. |
| `server.auth.saml.providers[].attribute_mapping.external_id` | String | Empty (persistent NameID) | No | Stable external ID attribute; required when NameID is transient or email. |
| `server.auth.saml.providers[].username_resolution.mode` | Enum | `prompt_on_first_login` | No | Resolve new-account username conflicts by prompting or rejecting. |
| `server.auth.saml.providers[].username_resolution.allow_custom_on_first_login` | Boolean | `true` | No | Allow a new account to select a username during first login. |
| `server.auth.saml.providers[].admin_groups` | String list | Empty | No | Groups that grant Server Admin access; no external group grants admin by default. |
| `server.auth.saml.providers[].role_mapping.{admin,moderator,user}` | String lists | Empty | No | Map assertion groups to regular-user roles; no groups are mapped by default and the highest matching role wins. |
| `server.auth.saml.providers[].nameid_format` | String | Persistent NameID URI | No | Requested SAML subject identifier format. |
| `server.auth.saml.providers[].sign_requests` | Boolean | `true` | No | Sign SP AuthnRequest and logout requests. |
| `server.auth.saml.providers[].clock_skew` | Duration | `2m` | No | Allowed clock skew when validating assertion times. |
| `server.auth.saml.providers[].cert_expiry_days` | Integer | `3650` | No | Validity in days for an auto-generated SP certificate. |
| `server.auth.saml.providers[].auto_generate_cert` | Boolean | `true` | No | Create and rotate a self-signed SP certificate automatically. |
| `server.auth.saml.providers[].sp_cert_path`, `server.auth.saml.providers[].sp_key_path` | Paths | Empty | No | Optional operator-supplied SP certificate and key paths. Relative paths resolve under `{config_dir}/ssl/`; absolute paths are used as supplied. |
| `server.auth.saml.providers[].sp_private_key_pem` | Secret string | Generated when `auto_generate_cert` is enabled | No | Store the generated SP private key encrypted in `secrets.yml` as `enc:v1:`; with automatic certificate generation disabled, the operator-supplied key remains at `sp_key_path`. |
| `server.auth.saml.providers[].sp_private_key_pem_next` | Secret string | Empty | No | Staged SP private key, encrypted in `secrets.yml` as `enc:v1:` during the seven-day certificate overlap; shared through `srv_secrets` in Cluster Mode. |
| `server.auth.saml.providers[].sp_certificate_pem` | PEM string | Generated when `auto_generate_cert` is enabled | No | Current public SP certificate; shared configuration and never a secret. |
| `server.auth.saml.providers[].sp_certificate_pem_next` | PEM string | Empty | No | Staged public SP certificate published alongside the current certificate during rotation; shared configuration and never a secret. |
| `server.auth.saml.providers[].sp_promote_at` | RFC 3339 UTC timestamp | Empty | No | Time when the staged SAML keypair can be promoted, seven days after staging; shared configuration. |
| `server.auth.saml.providers[].slo_enabled` | Boolean | `true` | No | Enable SP-initiated and IdP-initiated single logout. |
| `server.auth.saml.providers[].idp_slo_url` | URL | Empty | No | IdP single-logout endpoint. |
| `server.auth.saml.providers[].allow_idp_initiated` | Boolean | `false` | No | Accept unsolicited IdP-initiated login assertions. |

The example configuration uses explicit group names and distinguished names;
they are not built-in mappings. Providers have no well-known settings; the
`/server/{admin_path}/web/well-known` page edits only the documented
`web.security.*` and contact inputs.

Operator-supplied SAML files must be regular, non-symlink files. At startup,
Caslink repairs the private-key file to mode `0600` and the service-user owner;
the certificate may use mode `0644`. A missing, unreadable, or mismatched file
disables only that provider, records an admin notice, and leaves the server and
other sign-in methods available.

## CLI Flags

Short flags: only `-h` (help) and `-v` (version). All other flags use long form.

| Flag | Default | Description |
|------|---------|-------------|
| `-h`, `--help` | — | Show help and exit |
| `-v`, `--version` | — | Show version, commit, and build date |
| `--mode MODE` | `production` | Application mode: `production`, `development`, or explicit `debug` |
| `--config DIR` | auto-detected | Configuration directory (contains `server.yml`) |
| `--data DIR` | auto-detected | Data directory (databases, GeoIP, uploads) |
| `--cache DIR` | auto-detected | Cache directory |
| `--backup DIR` | auto-detected | Backup directory |
| `--log DIR` | auto-detected | Log directory |
| `--pid FILE` | auto-detected | PID file path |
| `--address ADDR` | `[::]` | Listen address |
| `--port PORT` | auto (64xxx) | Listen on one port or `HTTP,HTTPS` (for example `--port 8090,8443`) |
| `--baseurl PATH` | `/` | URL path prefix for deployments mounted below a domain root (for example `/myproject`) |
| `--color MODE` | `auto` | ANSI output: `auto`, `yes`, `no`; requires a TTY, and only explicit `yes` overrides `NO_COLOR` or `TERM=dumb` |
| `--lang CODE` | `en` | Default language code (`en`, `es`, `fr`, `de`, `it`, `zh`, `ar`, `ja`) |
| `--shell CMD` | — | Shell integration: `completions` or `init` for bash, zsh, fish, sh, dash, ksh, or PowerShell |
| `--status` | — | Query the running server's `/server/healthz`, print health, and display the persisted update result without checking for releases |
| `--service CMD` | — | Service management: `start`, `stop`, `restart`, `reload`, `--install`, `--uninstall`, `--disable`, `--help` |
| `--daemon` | — | Detach from the terminal (daemonize) |
| `--debug` | — | Enable debug endpoints independently of application mode |
| `--maintenance CMD` | — | Offline maintenance: `backup [file]`, `restore <file>`, `update [cmd]`, `mode <mode>`, `setup` |
| `--update CMD` | — | Update operations: `check`, `yes`, `branch stable\|beta\|devel` |

`--update check` persists a successful release check for `--status`. Status shows
`available` or `current` only when the saved result is at most 48 hours old and
matches the running version; otherwise it shows `unknown` and the last successful
check time. Failed checks leave the last successful result unchanged. A failed
latest scheduled check is reported alongside that result and does not affect
health status or the command's health exit code.

## Terminal output

The server stores terminal preferences at the top level of `server.yml`:

```yaml
output:
  color: auto
  # Optional; explicit true/false overrides NO_COLOR on a non-dumb TTY.
  emoji: false
```

The CLI stores the same preferences in the `output` section of `cli.yml`.
`CASLINK_OUTPUT_COLOR` accepts `auto`, `yes`, or `no` and applies to the server
and CLI. `CASLINK_OUTPUT_EMOJI` accepts a boolean and applies to the server
and CLI.
Color and emoji output require a TTY. `TERM=dumb` disables configured color
and all emoji; on a TTY, `--color=yes` can override that restriction for ANSI
color only.

## Disaster-Recovery Restore Limits

Restore limits may be placed in `server.yml` or any hand-written drop-in that
supplies `server.restore`:

```yaml
server:
  restore:
    max_archive_size: 20GB
    max_expanded_size: 50GB
    max_files: 1000000
    max_path_length: 4096
```

Archive-size values accept a byte count or a `KB`, `MB`, `GB`, or `TB` suffix.
The archive limit applies to each file. Expanded-size and entry-count limits
apply to the combined full base and incremental archive before restore writes
files; path length is checked for every entry. Invalid or non-positive values
fall back to these defaults with a warning.

## Maintenance and Backup Disk Threshold

The configured disk-usage limit is stored in the file that currently supplies
`server.maintenance.cleanup`; a new/default value goes in `server.yml`:

```yaml
server:
  maintenance:
    cleanup:
      disk_threshold: 90
      log_retention_days: 7
```

Backups are skipped when disk usage exceeds `disk_threshold`; the default is
90 percent. The same setting applies to scheduled, admin-panel, API, and
offline maintenance backups. Values outside 1–100 are reset to 90 with a
warning. Rotated non-audit log archives older than `log_retention_days` are
removed by the daily log-rotation task; the default is 7 days. Audit archives
remain governed by their separate hash-chain retention policy. Values below
1 are reset to 7 days with a warning.

## Update Policy

Update settings are stored under `server.update` in the file that currently
supplies each value. A new/default value goes in `server.yml`; the server
never creates a hand-written drop-in. The release channel is `stable`, `beta`,
or `devel`; `daily`, `rolling`, `dev`, and `development` are accepted aliases
and are normalized to `devel`. Channels are cumulative: beta includes stable
releases, and devel includes beta and stable releases.

```yaml
server:
  update:
    branch: stable
    auto_install: false
    defer_days: 0
    cli_min_version: ""
    agent_min_version: ""
```

`auto_install` controls scheduled update installation; when false, the
scheduled task only reports eligible updates. When enabled, a server started
with system privileges stages the verified release for the next privileged
startup. systemd, launchd, runit, s6, and FreeBSD rc.d restart after staging;
OpenRC and SysV wait for the next service restart. User-mode servers and
Windows services do not replace the server binary automatically. `defer_days`
(0–365) applies to scheduled stable and beta updates. Manual update checks
ignore this delay; devel uses the running binary's build epoch instead. The
minimum client versions are returned by `/api/autodiscover` and are not
derived from the server version.

On the privileged restart, the server independently fetches the official
release checksum before replacing its binary. The new process must bind its
listeners and pass readiness within 60 seconds. If it exits before readiness,
the next privileged start restores the previous binary and records the
version-scoped failure in the audit log and admin notification center.

The companion CLI has no channel setting. It follows the release channel
published by the server it contacts through `/api/autodiscover`.

The CLI download directory and optional authentication requirement may be
placed in `server.yml` or any hand-written drop-in:

```yaml
cli:
  binary_download:
    # Empty uses {data_dir}/cli.
    dir: ""
    require_auth: false
```

Provision that directory with one release channel's `caslink-cli-{os}-{arch}`
files, `version.txt`, and `sha256.txt`. The server verifies each binary against
the checksum manifest before publishing its version or serving it. When
`require_auth` is true, the versioned CLI binary download route requires a
bearer token.

## Environment Variable Details

Environment variables are read only for the settings listed here. Settings
and precedence follow the individual entries below. Directory and first-run
variables use the exact names shown. CLI flags take precedence where the
corresponding flag is supported.

### Server

| Variable | Example | Description |
|----------|---------|-------------|
| `MODE` | `production` | Application mode: `production`, `development`, or explicit `debug`; aliases include `dev`, `devel`, and `prod` |
| `DEBUG` | `true` | Explicitly enable debug endpoints for truthy values; any non-empty value overrides the `debug` mode default (`false` disables endpoints) |
| `PORT` | `8080` or `8080,8443` | Listen on one port or HTTP,HTTPS ports |
| `LISTEN` | `0.0.0.0` | Listen address |
| `DOMAIN` | `example.com` | Public hostname allowlist; the first valid entry is the primary URL hostname |
| `CASLINK_OUTPUT_COLOR` | `auto` | Server and CLI color preference: `auto`, `yes`, or `no`; applies only on a TTY |
| `CASLINK_OUTPUT_EMOJI` | unset | Server and CLI emoji preference; accepts a boolean and applies only on a non-dumb TTY |
| `I2P_ENABLED` | `true` | Seed the I2P eepsite state on first run only; `--i2p` applies at every start |
| `NO_COLOR` | `1` | Disable automatic terminal colors when non-empty |
| `TERM` | `dumb` | Terminal type; `dumb` disables configured colors and emoji output |
| `HOSTNAME` | `caslink.example.com` | Hostname fallback used when resolving the public hostname |
| `CLUSTER_API_KEY` | unset | Optional 64–512 character printable-ASCII global cluster key for automation; only its SHA-256 hash is stored, and it grants global Server Admin authority |
| `CLUSTER_API_SERVER` | unset | Optional primary base URL for automated join; read until this node joins, and ignored by the primary itself |

### Client

The CLI reads only the variables listed here. Flags override environment
values, which override `cli.yml` settings.

| Variable | Config key | Description |
|----------|------------|-------------|
| `CASLINK_SERVER_PRIMARY` | `server.primary` | Primary server URL; overridden by `--server` |
| `CASLINK_SERVER_TIMEOUT` | `server.timeout` | Positive Go duration for API requests |
| `CASLINK_TOKEN` | `auth.token` | Bearer token; used for this invocation and never saved |
| `CASLINK_OUTPUT_FORMAT` | `output.format` | `table`, `json`, or `csv`; overridden by `--output` |
| `CASLINK_OUTPUT_COLOR` | `output.color` | `auto`, `yes`, or `no`; overridden by `--color` |
| `CASLINK_OUTPUT_EMOJI` | `output.emoji` | Boolean emoji preference |
| `CASLINK_DEBUG` | `debug` | Boolean debug-output setting; `--debug` enables debug output |

### Admin

Set the admin contact address with `server.contact.admin.email` and the admin
UI segment with `server.admin_path` in the configuration files. These settings
are not environment-variable overrides.

### Paths

| Variable | Example | Description |
|----------|---------|-------------|
| `CONFIG_DIR` | `/etc/webappsgo/caslink` | Configuration directory; overridden by `--config` |
| `DATA_DIR` | `/var/lib/webappsgo/caslink` | Data directory; overridden by `--data` |
| `CACHE_DIR` | `/var/cache/webappsgo/caslink` | Cache directory |
| `LOG_DIR` | `/var/log/webappsgo/caslink` | Log directory; overridden by `--log` |
| `BACKUP_DIR` | `/var/backups/webappsgo/caslink` | Backup directory; overridden by `--backup` |
| `PID_FILE` | `/run/caslink.pid` | PID file path; overridden by `--pid` |

The `server.admin_path` setting defaults to `administration`; reserved route
names and invalid values fall back to that default.

### URL path prefix

Set `server.baseurl` or pass `--baseurl /myproject` when the application is
mounted below a domain root. Both `/myproject` and `/myproject/` are accepted.
For reverse-proxy deployments, a trusted proxy's `X-Forwarded-Prefix`,
`X-Forwarded-Path`, or `X-Script-Name` takes precedence. Forwarded prefix
headers from untrusted peers are ignored. Configure the proxy address under
`server.trusted_proxies.additional` before relying on forwarded headers.

### Database

| Variable | Example | Description |
|----------|---------|-------------|
| `DATABASE_DIR` | `/var/lib/webappsgo/caslink/db` | SQLite directory, read on every startup; defaults to `{data_dir}/db`. The container image sets `/data/db/sqlite`. |
| `DB_TYPE` | `postgres` | First-run database driver: `sqlite` (`sqlite3`), `postgres` (`pgsql`, `postgresql`), `mysql` (`mariadb`), `mssql`, or `libsql` (`turso`). `DATABASE_DRIVER` is a deprecated alias. |
| `DB_HOST` | `db.example.com` | First-run database host, IP, Unix socket, or SQLite file path. A host name requires `DB_TYPE`. |
| `DB_PORT` | `5432` | First-run database port; defaults to the selected driver's standard port. |
| `DB_NAME` | `caslink` | First-run database name. |
| `DB_USER` | `caslink` | First-run database user name. |
| `DB_PASSWORD` | `xxxxx` | First-run database password, stored in `secrets.yml`. |
| `DB_TOKEN` | `xxxxx` | First-run libSQL auth token, stored in `secrets.yml`. |
| `DATABASE_URL` | `postgres://...` | First-run database URL; overrides all `DB_*` values and is saved to `server.yml` or `secrets.yml` when it contains credentials. |
| `CACHE_TYPE` | `valkey` | First-run cache type: `valkey`, `redis`, `memory`, or `none`. |
| `CACHE_HOST` | `cache.example.com` | First-run cache host or Unix socket such as `unix:///run/valkey/valkey.sock`; sockets are saved as `host` so the separate user, password, and database settings apply. |
| `CACHE_PORT` | `6379` | First-run cache port; unused for a Unix socket. |
| `CACHE_DB` | `0` | First-run cache database index. |
| `CACHE_USER` | `default` | First-run cache ACL user name. |
| `CACHE_PASSWORD` | `xxxxx` | First-run cache password, stored in `secrets.yml`. |
| `CACHE_URL` | `valkey://...` | First-run cache URL; overrides all `CACHE_*` values and is saved to `server.yml` or `secrets.yml` when it contains credentials. |

Database and cache variables seed their respective connections on first run;
URL variables take precedence over their separate settings. Saved values are
not overridden on later starts. Edit the owning configuration or use the admin
database settings to change them. `DATABASE_DIR` changes the SQLite file
directory on every startup; it does not select the database driver.

Database URLs select the driver by scheme. SQLite accepts an absolute file
path or a `file:` URL; PostgreSQL accepts `postgres://` and `postgresql://`;
MySQL and MariaDB accept `mysql://` and `mariadb://`; SQL Server accepts
`sqlserver://` and `mssql://`. PostgreSQL libpq key-value strings and SQL
Server ADO.NET `Key=Value` strings are also accepted. For example:

```text
host=db.example port=5432 dbname=caslink user=caslink password='your password' sslmode=require
Server=db.example,1433;Database=caslink;User Id=caslink;Password={your;password};Encrypt=True
```

Do not use `jdbc:` URLs or a native key-value format for another driver.
Credentials in URLs or native strings are stored encrypted in `secrets.yml`;
logs and configuration output redact them. Use separate password fields when
the password contains ambiguous URL-encoding sequences. `DB_TYPE` selects the
driver for separate settings; a recognized connection string selects its own
driver and takes precedence over a conflicting type setting.

### First-run branding

| Variable | Example | Description |
|----------|---------|-------------|
| `APPLICATION_NAME` | `Caslink` | Seeds the application title on first run |
| `APPLICATION_TAGLINE` | `Short links, under your control` | Seeds the application description on first run |

### TLS / Let's Encrypt

Configure TLS and Let's Encrypt under `server.ssl` in the configuration files.
No environment-variable overrides are defined for these settings.
For DNS-01, set `server.ssl.letsencrypt.dns_provider` to a lego provider name
and enter its credentials on the Server Admin SSL page. Credential values are
encrypted in `secrets.yml`, never returned by the API, and never shown again
after saving.

### Email / SMTP

| Variable | Example | Description |
|----------|---------|-------------|
| `SMTP_HOST` | Empty | SMTP server host |
| `SMTP_PORT` | `587` | SMTP server port |
| `SMTP_USERNAME` | `user` | SMTP auth username |
| `SMTP_PASSWORD` | `pass` | SMTP auth password |
| `SMTP_TLS` | `auto` | SMTP TLS mode: `auto`, `starttls`, `tls`, or `none` |
| `SMTP_FROM_NAME` | `Caslink` | Sender display name |
| `SMTP_FROM_EMAIL` | `no-reply@example.com` | Sender email address |

### Features & Limits

Configure feature and limit settings in their owning configuration sections,
such as `server.rate_limit`, `server.geoip`, `server.metrics`, and
`caslink.url`. No environment-variable overrides are defined for these
settings.

Federation has no environment-variable override. Its default is disabled. When enabled, peers and publications are stored in the users database and the signing identity is stored at `{data_dir}/federation/ed25519.key` with owner-only permissions.

### Client / Maintenance

The client reads its documented `CASLINK_*` variables and `NO_COLOR`. Server development request logs use the same TTY, `NO_COLOR`, and `TERM=dumb` policy; `--color=yes` is the server's only override for those environment guards. Offline backup passwords are supplied through the maintenance command mechanisms.

| Variable | Example | Description |
|----------|---------|-------------|
| `CASLINK_SERVER_PRIMARY` | `https://caslink.example.com` | Client's primary server URL; overridden by `--server` |
| `CASLINK_TOKEN` | `token-value` | Client bearer token; used after `--token` and `--token-file`, before saved config and standalone token file |
| `NO_COLOR` | `1` | Disable coloured output (any non-empty value) |
| `CASLINK_OUTPUT_COLOR` | `auto` | Client color preference: `auto`, `yes`, or `no` |
| `CASLINK_OUTPUT_EMOJI` | `true` | Client emoji preference: boolean |

## `server.yml` Reference

The file is created automatically at `{config_dir}/server.yml` on first run. It may hold any setting; drop-ins override it, and credentials belong in `{config_dir}/secrets.yml`. Restart when changing a setting documented as restart-required.

SMTP settings may be stored in `server.yml` or any `server.d/` drop-in under `server.notifications.email`. The TLS mode defaults to `auto`: port 465 uses implicit TLS; other ports issue EHLO first and use STARTTLS when offered. `starttls` requires a successful upgrade, `tls` uses implicit TLS, and `none` uses plaintext. SMTP credentials are sent only after TLS is active. The SMTP password is stored in `secrets.yml`.

### Drop-ins

Optional drop-ins live in `{config_dir}/server.d/`; operators may choose any filename ending in `.yml` or `.yaml`. Examples include `branding.yml` (`server.branding`, `server.seo`, and `web.ui`), `pages.yml` (`server.pages`), `contact.yml` (`server.contact`), `privacy.yml` (`server.privacy`, `server.compliance`, and `server.tracking`), and `notifications.yml` (`server.notifications`). Notification retention is configured by `server.notifications.retention_days` (1–3650 days, default 30) and can be changed in the admin panel. A setting is written to the file that supplies it.

Optional analytics are configured under `server.tracking` (`type`, `id`, and `url`) and managed at `/server/{admin_path}/tracking`. Supported types are `google`, `matomo`, `piwik`, `owa`, `fathom`, `plausible`, `umami`, `simple`, and `cloudflare`. Tracking scripts load only after analytics consent; the same-origin script endpoint returns 404 without current consent, and provider scripts are suppressed on Tor and I2P requests. Self-hosted provider URLs must use absolute HTTP or HTTPS URLs without credentials, query strings, or fragments.

### Server

```yaml
server:
  # Omit this key to select and persist an available port in 64000-64999;
  # the application container uses port 80 by default.
  # Listen address; use "0.0.0.0" for IPv4-only.
  address: "[::]"
  # production | development
  mode: production
  # Hostname detected at first run, for reference only; set DOMAIN to choose
  # the public hostname.
  fqdn: "{hostname}"
  # URL path prefix; trusted reverse-proxy prefix headers take precedence.
  baseurl: /
  # Version segment for API routes.
  api_version: v1
  # Admin UI URL segment.
  admin_path: administration
  daemonize: false
  pid: true
```

### Branding

Branding and theme settings may be stored in `{config_dir}/server.yml` or a `server.d/` drop-in; they are not generated in a separate branding file.

```yaml
server:
  branding:
    title: Caslink
    tagline: ""
    description: ""
    # HTTPS URL, data URI, or a file in {config_dir}/assets/.
    logo: ""
    # HTTPS URL, data URI, or a file in {config_dir}/assets/.
    favicon: ""
    content:
      about:
        format: md
        body:
          default: "Operator-authored About page extension."
      footer:
        format: html
        body: '<p>Operator-authored footer branding.</p>'
web:
  ui:
    # dark | light | auto
    theme: dark
    # Optional #RRGGBB accent; contrast is adjusted per theme.
    accent: ""
```

The Pages editors store About, Privacy, Terms, header, and footer content in the file that supplies `server.branding.content`. Page content is sanitized before rendering. About and Privacy extend built-in content; Terms replaces it; header and footer accept HTML fragments only. The editor's reset action removes the entry so the built-in content applies again. Legacy `server.branding.logo_url`, `favicon_url`, `default_theme`, and `primary_color` keys are migration inputs only; use `logo`, `favicon`, `web.ui.theme`, and `web.ui.accent` in new configuration.

### SEO

```yaml
server:
  seo:
    # Meta keyword list injected into public page <head>.
    keywords: []
```

### Admin Panel

```yaml
server:
  admin_path: administration
  contact:
    admin:
      email: admin@example.com
```

### SSL / TLS

```yaml
server:
  ssl:
    enabled: false
    # Path to PEM certificate file.
    cert: ""
    # Path to PEM private key file.
    key: ""
    min_version: TLS1.2
    letsencrypt:
      enabled: false
      # Defaults to admin email.
      email: ""
      # http-01 | tls-alpn-01 | dns-01
      challenge: http-01
      # Lego provider name when challenge is dns-01.
      dns_provider: ""
      # true = use LE staging CA (for testing).
      staging: false
      domains: []
```

### Database

```yaml
server:
  database:
    # sqlite | libsql | postgres | mysql | mssql
    driver: sqlite
    # For network databases:
    url: ""
    host: ""
    port: 0
    name: caslink
    username: caslink
    password: ""
    sslmode: ""
    # Always-on SQLite mirror when the primary database is remote.
    cache:
      path: "{data_dir}/db/cache.db"
      sync_interval: 30s
      max_age: 1h
```

Every `server.database.*` setting requires a restart. Credential fields are
stored in `secrets.yml`; the other fields may be stored in `server.yml` or a
drop-in.

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.database.driver` | Enum | `sqlite` | Yes | Select SQLite, libSQL, PostgreSQL, MySQL, or SQL Server. |
| `server.database.url` | Connection URL | Empty | Yes | Configure the complete database connection; credentials in the URL are moved to `secrets.yml`. |
| `server.database.host` | Host, IP, socket, or SQLite path | Empty | Yes | Set the connection host or supported Unix socket; SQLite also accepts an absolute file path. |
| `server.database.port` | Integer | `0` (driver default) | Yes | Set the database listener port. |
| `server.database.name` | String | `caslink` | Yes | Select the database name. |
| `server.database.username` | String | `caslink` | Yes | Set the database user name. |
| `server.database.password` | Secret string | Empty | Yes | Set the database password in `secrets.yml`. |
| `server.database.token` | Secret string | Empty | Yes | Set the libSQL authentication token in `secrets.yml`. |
| `server.database.sslmode` | TLS mode | Empty (driver default) | Yes | Select database TLS and certificate verification behavior. |
| `server.database.ssl_ca` | File name | Empty | Yes | Select a private CA file under `{config_dir}/ssl/`. |
| `server.database.ssl_cert` | File name | Empty | Yes | Select the client certificate under `{config_dir}/ssl/`. |
| `server.database.ssl_key` | File name | Empty | Yes | Select the client private key under `{config_dir}/ssl/`. |
| `server.database.cache.path` | File path | `{data_dir}/db/cache.db` | Yes | Set the local SQLite mirror file used with a remote primary. |
| `server.database.cache.sync_interval` | Duration | `30s` | Yes | Set how often background synchronization refreshes the mirror. |
| `server.database.cache.max_age` | Duration | `1h` | Yes | Read from the remote while it is reachable when a mirror table is older than this age. |

The SQLite mirror is always on when the primary driver is remote; there is no
`enabled` or `offline_mode` setting. A local SQLite primary does not create a
second mirror. The mirror is not served until its first complete sync succeeds.

SQLite is the default. Its files are `server.db` and `users.db` under
`DATABASE_DIR`, or under `{data_dir}/db` when the variable is unset. The
container image sets `DATABASE_DIR=/data/db/sqlite` explicitly. Two database
files are created:

- `server.db` — server config, admin sessions, audit log, scheduler state
- `users.db` — users, API tokens, sessions, custom domains, organizations, URLs,
  click records, daily click aggregates, and QR-code cache rows

### Cache

Cache settings reload without a server restart. Credentials are stored in
`secrets.yml`; TLS file names resolve inside `{config_dir}/ssl/`.

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.cache.type` | Enum | `memory` | No | Select `none`, `memory`, `valkey`, or `redis`. |
| `server.cache.url` | Connection URL | Empty | No | Configure the complete cache connection; URL credentials are moved to `secrets.yml`. |
| `server.cache.host` | Host or Unix socket | `localhost` | No | Set the cache host or socket path when no URL is used. |
| `server.cache.port` | Integer | `6379` | No | Set the cache listener port. |
| `server.cache.username` | String | Empty | No | Set the optional cache ACL user name. |
| `server.cache.password` | Secret string | Empty | No | Set the cache password in `secrets.yml`. |
| `server.cache.db` | Integer | `0` | No | Select the Redis-compatible logical database. |
| `server.cache.tls` | Boolean | `false` | No | Enable TLS for the cache connection. |
| `server.cache.tls_skip_verify` | Boolean | `true` | No | Skip certificate verification when TLS is enabled and no custom CA is configured. |
| `server.cache.tls_ca` | File name | Empty | No | Select a private CA file under `{config_dir}/ssl/`; configuring it enables certificate verification against that CA. |
| `server.cache.tls_cert` | File name | Empty | No | Select the client certificate under `{config_dir}/ssl/`. |
| `server.cache.tls_key` | File name | Empty | No | Select the client private key under `{config_dir}/ssl/`. |
| `server.cache.pool_size` | Integer | `10` | No | Set the maximum cache connection pool size. |
| `server.cache.min_idle` | Integer | `2` | No | Set the minimum idle cache connections. |
| `server.cache.timeout` | Duration | `5s` | No | Set the cache operation timeout. |
| `server.cache.prefix` | String | `caslink:` | No | Prefix application cache keys. |
| `server.cache.ttl` | Duration | `1h` | No | Set the default cache entry lifetime. |
| `server.cache.cluster` | Boolean | `false` | No | Enable Valkey/Redis Cluster mode. |
| `server.cache.cluster_nodes` | String list | Empty | No | List the nodes used by Valkey/Redis Cluster. |

### Rate Limiting

```yaml
server:
  rate_limit:
    read: { requests: 120, window: 60 }
    write: { requests: 10, window: 60 }
    health: { requests: 120, window: 60 }
    strict: { requests: 10, window: 900 }
    auth_failures:
      requests: 5
      window: 900
      prefix_requests: 20
      global_requests: 1000
    file_upload: { requests: 10, window: 3600 }
    global_burst: 240
    auth:
      login: { requests: 5, window: 900 }
      password_reset: { requests: 3, window: 3600 }
      registration: { requests: 5, window: 3600 }
```

The always-on nested policy may be stored in `server.yml` or a `server.d/` drop-in. Anonymous
requests use per-IP counters; valid Bearer tokens use per-token counters.
Counters use a weighted sliding window and are flushed to `server.db` every
30 seconds and at shutdown. When Redis or Valkey is configured, its shared
counters enforce the same limits across instances; an unavailable cache uses
local counters and appears as a degraded health check until it recovers.
Limits can also be changed from the Server Admin Rate Limiting page or its
`GET`/`PATCH /api/v1/server/{admin_path}/security/ratelimit` API. Counts are
bounded from 1 to 1,000,000 and windows from 1 to 86,400 seconds. A denied
request returns HTTP 429 with `RATE_LIMITED` and its retry delay in the
`Retry-After` header.

### Session

```yaml
server:
  session:
    admin:
      cookie_name: admin_session
      # 30 days.
      max_age: 2592000
      # 24 hours.
      idle_timeout: 86400
    user:
      cookie_name: user_session
      # 7 days.
      max_age: 604800
      # 24 hours.
      idle_timeout: 86400
    extend_on_activity: true
    # auto | true | false
    secure: auto
    http_only: true
    # strict | lax | none
    same_site: strict
    timeout: "24h"
```

### Scheduler

All tasks run via the built-in cron scheduler. Override schedules or disable
skippable tasks under the root `scheduler` mapping:

```yaml
scheduler:
  timezone: America/New_York
  catch_up_window: 1h
  geoip_update:
    schedule: "0 3 * * 0"
    enabled: true
  backup_daily:
    schedule: "0 2 * * *"
    enabled: true
  backup_hourly:
    schedule: "@hourly"
    enabled: false
```

Schedules and enabled states can also be changed on the Scheduler page. Tasks
marked non-skippable in AI.md cannot be disabled.
Each task accepts only `enabled`, `schedule`, `retry_on_fail`, `retry_delay`,
and `timeout`; an unknown task setting is ignored with one warning. The
default task timeout is one hour, and its cluster lock lease is twice the
timeout with a ten-minute minimum.

The daily task writes a dated full archive and the cumulative
`caslink-daily.tar.gz[.enc]` incremental. The optional hourly task is disabled
by default; enable `scheduler.backup_hourly.enabled` to maintain the single cumulative
`caslink-hourly.tar.gz[.enc]` incremental against the newest full backup. Daily
and hourly incrementals may have different full bases, and retention protects
both bases while their incrementals remain.

Offline restore uses `CASLINK_BACKUP_PASSWORD` for an encrypted archive and
`CASLINK_BACKUP_PASSWORD_NEW` for the separately entered scheduled-backup
password. Without the new-password variable, the server prompts twice and
requires matching values. After a successful restore, the new scheduled
password is encrypted in `secrets.yml` under the restored at-rest encryption
key. Unencrypted restores do not change the scheduled-backup password.

### Email / Notifications

```yaml
server:
  notifications:
    email:
      from:
        # Defaults to the app title.
        name: ""
        # Defaults to no-reply@{fqdn}.
        email: ""
      events:
        startup: false
        shutdown: false
        backup_complete: false
        backup_failed: true
        ssl_expiring: true
        ssl_renewed: false
        ssl_renewal_failed: true
        login_alert: true
        security_alert: true
        scheduler_error: true
        password_changed: true
        token_regenerated: true
        update_available: false
        update_installed: true
        update_failed: true
        update_staged: true
      smtp:
        host: ""
        port: 587
        username: ""
        # auto | starttls | tls | none
        tls: auto
```

The SMTP password is stored in `secrets.yml` under `server.notifications.email.smtp.password`. Email availability is determined by the startup/reload SMTP connection check. Email is disabled when SMTP is unavailable or the public FQDN cannot be resolved.

The admin notification settings page controls these server-wide email defaults and the notification-center retention period. Per-account email preferences override a server default only for events that expose an email preference; email delivery requires working SMTP.

### GeoIP

```yaml
server:
  geoip:
    deny_countries: []
    allow_countries: []
    unknown_behavior: allow
    tor_behavior: allow
    content_restrictions: {}
    presets: {}
```

GeoIP is always active; its database directory is fixed at
`{data_dir}/security/geoip`. Four MMDB files are downloaded from the latest
`sapics/ip-location-db` GitHub release and refreshed by the built-in weekly
scheduler. A missing or stale database degrades GeoIP lookup and fails open;
it does not disable authentication or stop the server. Country lists use
uppercase ISO 3166-1 alpha-2 codes. If both lists are set,
`allow_countries` takes precedence. Presets are operator-defined and never
applied automatically.

### Security

```yaml
server:
  security:
    password:
      min_length: 8
      require_uppercase: false
      require_lowercase: false
      require_number: false
      require_special: false
      # 0 disables expiry; compliance enforces at least 90.
      max_age_days: 0
      # 0 disables reuse checks; compliance enforces at least 12.
      history_count: 0
    tokens:
      default_expiry: 0
      max_expiry: 365d
      rotation_reminder: 90d
```

When `max_age_days` is greater than zero, the next login after expiry requires
a password change before other account actions. Password changes reject the
current password and the configured number of recent Argon2id password hashes.
Passwords set through an invite are temporary and require a change at first
login. HIPAA, SOC 2, or PCI-DSS compliance applies the strictest-wins minimums
for password length, complexity, expiry, and history.

`default_expiry` applies when a token is created without an explicit expiry;
`0` means no default expiry. `max_expiry` rejects requested lifetimes beyond
the configured limit for Server Admin, user, and organization API tokens.
`rotation_reminder` marks Server Admin tokens in the token list when their age
reaches the configured duration.

IP-block history retention is stored in the file that currently supplies the
setting. A new/default value goes in `server.yml`. It defaults to 90 days and
accepts values from 1 through 3650; active blocks and permanent blocks are
retained.

```yaml
# server.yml (or the drop-in that supplies this setting)
server:
  security:
    ip_blocks:
      history_retention_days: 90
```

### Compliance

```yaml
server:
  compliance:
    # When true, enforces stricter password policy and requires a backup
    # encryption password (AI.md PART 22).
    enabled: false
```

All compliance standards are disabled by default; enabling compliance applies
the strictest-wins baseline described in the security rules.

### Metrics (Prometheus)

```yaml
server:
  metrics:
    enabled: true
    root:
      enabled: true
    include_system: true
    include_runtime: true
    auth:
      allow_unauthenticated: false
    loki:
      max_entries: 1000
      max_age: 1h
    duration_buckets: [0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10]
    size_buckets: [100, 1000, 10000, 100000, 1000000, 10000000]
```

The three service tokens (`server.metrics.auth.tokens.prometheus`, `.grafana`, and `.loki`) are generated into `secrets.yml` with owner-only permissions when missing. The root `/metrics` aliases are enabled by default. Set `auth.allow_unauthenticated` only on a network firewalled from untrusted clients. Metrics endpoints remain internal-only; restrict them at the reverse proxy or firewall level.

### Tor

The hidden service starts automatically when a Tor executable is available;
there is no enable/disable switch. A blank `binary` is auto-detected from
`PATH`. `expose` controls whether the known onion address is published through
public discovery, the shared footer, and an Onion-Location meta on eligible
clearnet HTML pages, not whether Tor starts. The meta is omitted from onion/I2P
and error responses. The service uses
an app-owned Tor process and dedicated configuration/data directories.

```yaml
server:
  tor:
    # Publish the onion address on public surfaces.
    expose: false
    # Auto-detected from PATH when blank.
    binary: ""
    # Optional address shown on Tor responses only.
    contact_email: ""
    # Seconds to wait for Tor's control-port file.
    startup_timeout: 60
    # Use Tor for eligible outbound requests.
    use_network: false
    allow_user_preference: true
    max_circuits: 32
    # Seconds before abandoning circuit construction.
    circuit_timeout: 60
    # Seconds to wait for Tor network bootstrap.
    bootstrap_timeout: 180
    safe_logging: true
    max_streams_per_circuit: 100
    close_circuit_on_stream_limit: true
    bandwidth_rate: "1 MB"
    bandwidth_burst: "2 MB"
    max_monthly_bandwidth: "100 GB"
    num_intro_points: 3
    virtual_port: 80
```

### Features

```yaml
server:
  users:
    enabled: true
    registration:
      mode: open
      require_email_verification: false
      require_approval: false
      allow_disposable_emails: false
      # 1h, 6h, 24h, 48h, or 7d.
      invite_expiration: 7d
    roles:
      available: [admin, user]
      default: user
      permissions:
        admin: [read, write, delete, moderate]
        user: [read]
  orgs:
    enabled: true
    creation:
      mode: open
    max_per_user: 5
    roles: [owner, admin, member]
    invites:
      expiration_days: 7
    tokens:
      expiration_days: 90
      max_expiry_days: 365
    profile:
      default_visibility: public
    members:
      default_role: member
      require_2fa: false
      allow_invites: true
  features:
    custom_domains:
      max_domains_per_user: 5
      max_domains_per_org: 20
      require_ssl: true
      allow_apex: true
      allow_subdomain: true
      allow_wildcard: false
      verification_ttl: 24h
      reserved: [localhost, '*.local', '*.test', '*.example', '*.invalid']
      blocked_patterns: ['.*\\.(gov|mil|edu)$']
    federation:
      enabled: false
    totp_issuer: Caslink
    webauthn_display: Caslink
```

### URL Shortening

`allow_anonymous_creation` controls the server-rendered `POST /urls` form.
Guest creation is enabled on a fresh install; set it to `false` to require a
user session. API link creation remains Bearer-authenticated.

```yaml
caslink:
  url:
    min_random_length: 6
    max_custom_length: 50
    allow_anonymous_creation: true
    # never | 1h | 24h | 7d | 30d
    default_expiration: never
    allow_custom_codes: true
    # 0 = unlimited.
    per_user_limit: 0
    per_org_limit: 0
    reserved_words:
      - admin
      - api
      - auth
      - user
      - org
      - setup
      - healthz
      - swagger
      - graphql
      - graphiql
```

### Analytics

```yaml
caslink:
  analytics:
    enabled: true
    enable_geolocation: true
    anonymize_ips: true
    retention_days: 365
```

### QR Codes

```yaml
caslink:
  qr:
    default_size: 256
    max_size: 2048
    # png | svg | pdf
    default_format: png
    # low | medium | quartile | high
    error_correction: medium
```

### Web / CORS

```yaml
web:
  ui:
    # dark | light | auto
    theme: dark
  # Comma-separated origins; blank = same-origin only.
  cors: ""
  headers:
    # Honor Sec-GPC: 1 as a privacy opt-out.
    honor_sec_gpc: true
    # Honor DNT: 1 as a privacy opt-out.
    honor_dnt: false
  llms:
    # List public and authenticated API operations.
    include_endpoints: true
    # Include request schemas with listed operations.
    include_schemas: false
    # Up to 10 {title, content} Markdown sections.
    custom_sections: []
```

`/.well-known/llms.txt` and `/llms.txt` are always enabled. Custom section titles
must be 1–80 characters and content is limited to 4096 characters. HTML is
escaped and links are limited to HTTPS and relative paths. An operator-provided
`{data_dir}/web/.well-known/llms.txt` replaces the generated document.

When honored, browser privacy signals suppress personalization, analytics, and
nonessential cookies for the request and are recorded in the compliance audit
log. `Sec-GPC` is honored by default. `DNT` is ignored unless `honor_dnt` is
enabled; it does not set the CCPA sale opt-out.

### Compression

```yaml
server:
  compression:
    enabled: true
    # gzip level 1–9.
    level: 6
    # MIME types eligible for compression.
    types:
      - text/html
      - text/css
      - text/javascript
      - application/json
      - application/javascript
      - image/svg+xml
```

### Trusted Proxies

```yaml
server:
  trusted_proxies:
    # Extra public proxy IPs / CIDRs to trust for X-Forwarded-* headers
    # (private + link-local ranges are always trusted); hostnames refresh every 5 min.
    additional: []
    # auto or one supported client-IP header name.
    client_ip_header: auto
```

Client IP chains are walked from the nearest proxy toward the client. For
production, pin `client_ip_header` to the header your front proxy overwrites
or appends; the default `auto` checks `X-Forwarded-For`, `Forwarded`,
`CF-Connecting-IP`, `True-Client-IP`, `X-Real-IP`, then `X-Client-IP`.

## Audit Log

The append-only `audit.log` uses JSON Lines with a hash chain. Email addresses
are always masked and credential-like fields are redacted. Audit categories,
username display, user-agent capture, and logging enablement are controlled by
`log.audit`:

```yaml
log:
  audit:
    enabled: true
    file: audit.log
    type: json
    group: ""
    rotate: daily
    keep: none
    compress: false
    events:
      authentication: true
      configuration: true
      security: true
      tokens: true
      users: true
      backup: true
      server: true
      cluster: true
      token_usage: false
    mask_usernames: false
    include_user_agent: true
```

All event categories default to enabled except `token_usage`. The admin audit
viewer shows the configured retention policy and supports category, severity,
result, date, actor, IP, and event filters with JSON or CSV downloads.
Rotation runs through the built-in scheduler, follows UTC daily, weekly,
monthly, yearly, or size triggers, and accepts combinations such as
`weekly,50MB`. Retention accepts `none`, a day/week/month count, or `forever`.
The optional `log.audit.group` setting belongs in
`{config_dir}/server.d/logs.yml` and applies only in system mode. It names an
existing group; the server never creates groups. With a valid group, the log
directory is `2750` and `audit.log` is `0640` so group members can read it. If
the group is unset, invalid, or unknown, the directory remains `0755` and the
audit file is `0600`; an unknown group logs one warning. User mode ignores a
nonempty group setting, logs one warning, and keeps the directory `0700` and
the audit file `0600`.

## Modes

| Mode | Debug flag | Behaviour |
|------|-----------|-----------|
| `production` | off | Compact access logs, no pprof endpoints |
| `production` | on | Same as production plus pprof and verbose logs |
| `development` | off | Verbose chi logger |
| `development` | on | Full debug: pprof, `/debug/*` endpoints, verbose logs |
| `debug` | off | Debug-mode diagnostics with `/debug/*` endpoints disabled |
| `debug` | on | Debug-mode diagnostics and authenticated `/debug/*` endpoints |

`--mode debug` or `MODE=debug` selects the distinct `debug` application mode and defaults the debug flag on. Explicit `--debug` or any non-empty `DEBUG` value overrides that default; for example, `MODE=debug DEBUG=false` keeps mode `debug` while disabling debug endpoints. `MODE=development` alone does not enable them. When enabled, every `/debug/*` route requires `Authorization: Bearer <server.token>`; without the operator token the request is unauthorized. The token enables access but does not bypass any other authentication or security checks.

The authenticated debug routes include `/debug/pprof` and its profiles (`/debug/pprof/heap`, `/goroutine`, `/allocs`, `/block`, `/mutex`, `/threadcreate`, `/cmdline`, `/profile`, `/symbol`, and `/trace`), `/debug/vars`, `/debug/config`, `/debug/routes`, `/debug/cache`, `/debug/db`, `/debug/scheduler`, `/debug/memory`, `/debug/goroutines`, `/debug/error500`, and `/debug/components`. Configuration and process diagnostics redact secret values; command-line diagnostics expose only the executable name. All debug routes return 404 while debug is disabled.

## I2P eepsite

The server can publish the HTTP application through an I2P eepsite. `server.i2p.enabled` defaults on in application containers and off on hosts. System containers running systemd or OpenRC count as hosts, so I2P stays off there unless explicitly enabled. An explicit YAML value overrides that computed default. `I2P_ENABLED` seeds the setting on first run only; after that, edit the configuration or use the `--i2p` command-line flag, which takes precedence on every start. `--i2p=false` explicitly disables the feature.

```yaml
server:
  i2p:
    enabled: false
    expose: false
    binary: ""
    sam_address: 127.0.0.1:7656
    virtual_port: 80
    inbound_length: 3
    outbound_length: 3
    inbound_quantity: 5
    outbound_quantity: 5
    signature_type: 7
    bootstrap_timeout: 300
```

The server starts the dedicated loopback backend only after the regular HTTP listener is serving. It prefers an available `i2pd` binary and otherwise connects to the configured external SAM bridge. Destination keys are persisted under the configured data directory. `expose` controls whether the eepsite address appears in public autodiscovery and health responses. Health endpoints are public and report normalized status; the hostname is included only when `expose` is true. The admin page reports operational details.
