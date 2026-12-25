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
| `{config_dir}/server.d/` | Optional overrides. Any operator-named `*.yml` or `*.yaml` files are loaded in byte-wise filename order; `server.d/cluster.yml` is always applied after them in Cluster Mode. Hidden files, backups (`*.bak`, `*~`, `*.orig`), other extensions, and subdirectories are ignored. Drop-ins and the directory may be symlinks. A symlinked drop-in is read through its link, but the target is never written, chmodded, or chowned; a group- or world-writable target is ignored. Settings supplied by a symlinked drop-in cannot be changed through the WebUI, API, or CLI. |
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
named provider lists `auth.oidc.providers`,
`auth.ldap.providers`, and `auth.saml.providers`: entries merge
by `name`, allowing `secrets.yml` to add provider credentials without
repeating the provider definition.

## Missing, empty, and invalid values

Missing and `null` values do not set a key. Empty values (`""`, `[]`, `{}`)
normally do the same, so the next lower layer applies. The following settings
give empty a defined meaning and therefore use that meaning instead:

- `server.public_origin`: use the first valid `DOMAIN` host.
- `server.baseurl`: serve from the domain root; an empty `server.token` is
  generated on first run.
- `db.driver`: keep the SQLite default; `db.url`: use SQLite at
  `{db_dir}/server.db`; `db.port`: use the selected driver's default port.
- `log.level`: follow the run mode. Empty `log.access.custom` falls back to
  `log.custom`; if both are empty while custom access formatting is selected,
  Apache formatting is used with a warning. Empty `log.audit.compress` follows
  `log.compress`.
- `log.syslog.address` and `metrics.loki.url`: disable delivery to that sink.
- `ssl.key`: use the key in `ssl.cert`; `ssl.letsencrypt.email`: use
  `contact.admin.email`; `ssl.letsencrypt.domains: []`: use the resolved
  hostnames.
- `web.cors`: send no CORS headers; `web.headers.dns_prefetch_control`: omit
  the header; `web.security.keyservers: []`: publish to no keyservers;
  `web.security.policy`: use the built-in safe-harbor text;
  `web.ui.accent`: use the built-in accent; and
  `web.announcements.messages: []`: display no banners.
- `security.encryption_key`: generate a key on first run;
  `security.blocklists.reject_message`: use the translated forbidden message.
- `user.preferences.use_tor_network`: inherit `tor.use_network`;
  `user.registration.allowed_domains: []`: allow all email domains.
- `notify.email.from_name` and `notify.email.from_email`: use the application
  title and `no-reply@{fqdn}`, respectively; an empty
  `notify.email.smtp_host` leaves local SMTP autodetection enabled.
- `contact.admin.email`: behave as unset; `contact.general.email`: publish no
  general contact address (delivery to the general recipient still uses
  `contact.admin.email`).
- `update.cli_min_version` and `update.agent_min_version`: enforce no minimum;
  `tor.contact_email`: show no contact address; `tor.binary` and `i2p.binary`:
  detect the executable; and `branding.content.{name}.body`: show only the
  built-in page content.

For invalid values, the setting's default type, range, or validation applies:
the value is ignored with one warning naming the file, line, and key, and the
next lower layer applies. A malformed file is skipped at startup; while
running, its last good copy remains active. Invalid values normally do not
stop startup. A rejected database URL instead starts the server in maintenance
mode without substituting another database.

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

Cluster mode is detected from the primary database; there is no separate
cluster-enable switch. The default local SQLite primary runs as a single
instance. A shared remote PostgreSQL, MySQL/MariaDB, or MSSQL primary
auto-enables Cluster when several nodes use it. Cluster mode requires that
supported remote SQL primary and Valkey/Redis for the shared cache. libSQL
does not qualify because it lacks the advisory locks required for
initialization and election, so a libSQL primary always runs as a single
instance. Cluster nodes share the same database and cache.

Listener, hostname, mode, API version, base URL, daemonization, PID file,
debug settings, database, cache, SSL, trusted-proxy, and cluster settings are
node-local, except `cluster.prune_after`, which is shared. Other
settings are shared through the database and each node's generated
`server.d/cluster.yml`. Hand-written
`server.yml` and drop-ins are not synchronized. A local value for a shared key
is shadowed by the generated cluster file and has no effect. Credentials sync
separately through the encrypted secrets synchronization.

Every key in `secrets.yml` is shared through the encrypted `srv_secrets` table,
except `security.encryption_key`, which is delivered to joining nodes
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

## Reference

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
| `healthz.root.enabled` | Boolean | `false` | No | Mount the optional root `/healthz` alias to the canonical `/server/healthz` handler. |

There are no well-known configuration keys. Well-known entries are generated
from their documented inputs, including `web.security.*` and
`contact.security.email`; operator files under
`{data_dir}/web/.well-known/` can override generated entries.

### General server and web settings

This catalog covers non-secret server and web settings. Database, cache,
credential, and provider settings are documented in their own sections.
Settings take effect on reload unless the Restart column says **Yes**. A
**Graceful** label means the server applies the change through the documented
live route, HTTP-server, or Tor-child replacement without downtime. The
restart-required set is `server.port`, `server.address`, the TLS listener
keys under `ssl` (`enabled`, `cert`, `key`, `min_version`),
`config.dir`, `data.dir`, `cache.dir`, `log.dir`, `backup.dir`,
`server.daemonize`, `server.pid`, `log.audit.group`, and `log.audit.file`;
`ssl.letsencrypt.*` remains hot-reloadable.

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
| `server.mode` | Enum | `production` | Yes | Select production, development, or explicitly opted-in debug behavior; the mode is fixed at startup. |
| `server.fqdn` | Hostname | Detected hostname | No | Hostname recorded for operator reference; it is not a public URL source. Set `DOMAIN` to configure the public host. |
| `server.baseurl` | URL path | `/` | No | Mount the application below a domain root. |
| `server.api_version` | String | `v1` | No | Version segment used by versioned API routes. |
| `server.admin_path` | String | `administration` | Graceful | URL segment for Server Admin pages; routes are re-registered while the server keeps serving. |
| `server.daemonize` | Boolean | `false` | Yes | Detach the server from its controlling terminal. |
| `server.pid` | Boolean | `true` | Yes | Create and check the service PID file. |
| `url_detection.learning` | Boolean | `true` | No | Learn public URL origins from trusted requests. |
| `url_detection.min_samples` | Integer | `3` | No | Samples required before accepting a learned origin. |
| `url_detection.sample_window` | Duration | `5m` | No | Time window for origin-learning samples. |
| `url_detection.log_changes` | Boolean | `true` | No | Log changes to the detected public origin. |
| `url_detection.live_reload` | Boolean | `true` | No | Apply learned-origin changes without restart. |
| `server.public_origin` | Origin | (empty) | No | Fixed origin for activation links and an own-origin trust entry; it must be an absolute origin without credentials, query, fragment, or path. Empty uses the first valid `DOMAIN` host and the PART 8 scheme order. A trusted proxy's last reported scheme is stored in `learned_origins` and survives restarts; with no HTTPS listener, public origin, or HTTPS proxy observation, links use HTTP and the URL settings page shows a notice. |
| `log.audit.enabled` | Boolean | `true` | No | Enable the audit log. |
| `log.audit.file` | Filename | `audit.log` | Yes | Audit log filename under the log directory; changing it requires restart. |
| `log.audit.type` | Enum | `json` | No | Audit record format. |
| `log.audit.rotate` | Enum | `daily` | No | Audit log rotation interval. |
| `log.compress` | Boolean | `false` | No | Compress rotated archives for every log kind; `log.audit.compress` may override the audit log. |
| `log.audit.compress` | Boolean or empty | Empty (inherits `log.compress`) | No | Override compression for audit archives with `true` or `false`; empty follows the global setting. |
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
| `log.syslog.enabled` | Boolean | `false` | No | Forward configured log streams to the syslog sink; enabling it requires a valid address. |
| `log.syslog.forward_debug` | Boolean | `false` | No | Also forward the debug stream to syslog when enabled. |
| `log.syslog.address` | Host and port or Unix socket path | Empty | No | Select the syslog destination; empty disables syslog delivery. |
| `log.syslog.transport` | Enum | `udp` | No | Choose `udp`, `tcp`, or `tls` transport. |
| `log.syslog.app_name` | String | `{project_name}` | No | Set the syslog APP-NAME value. |
| `log.syslog.facility` | Enum | `user` | No | Set the syslog facility. |
| `log.syslog.tls_verify_peer` | Boolean | `true` | No | Verify the syslog server certificate when using TLS. |
| `log.syslog.tls_ca_file` | File path | Empty | No | Set the CA bundle used to verify a TLS syslog server. |
| `log.syslog.tls_client_cert_file` | File path | Empty | No | Set the client certificate for mutual TLS to syslog. |
| `log.syslog.tls_client_key_file` | File path | Empty | No | Set the client key for mutual TLS to syslog. |
| `log.access.rotate` | Rotation policy | `monthly` | No | Rotate the access log monthly. |
| `log.{server,error,security,debug}.rotate` | Rotation policy | `weekly,50MB` (inherited) | No | Rotate the selected log weekly or at the configured size limit. |
| `log.{access,server,error,audit,security,debug}.keep` | Retention policy | `none` (inherited) | No | Set retention for rotated log archives; `none` deletes archives on rotation. |
| `maintenance.self_healing.retry_interval` | Duration | `30s` | No | Delay between automatic recovery attempts. |
| `maintenance.self_healing.max_attempts` | Integer | `0` (unlimited) | No | Maximum automatic recovery attempts. |
| `maintenance.cleanup.disk_threshold` | Percentage | `90` | No | Skip backup work when disk usage exceeds this percentage. |
| `maintenance.cleanup.log_retention_days` | Integer | `7` | No | Retain rotated non-audit log archives for this many days. |
| `maintenance.notify.on_enter` | Boolean | `true` | No | Email `contact.admin.email` with the `maintenance_entered` template when maintenance starts, if email is available. |
| `maintenance.notify.on_exit` | Boolean | `true` | No | Email `contact.admin.email` with `maintenance_recovered` when the server leaves maintenance mode, if email is available. |
| `branding.title` | String | `Caslink` | No | Site and application title. |
| `branding.tagline`, `branding.description` | String | Empty | No | Short and long descriptions of the application. |
| `branding.logo`, `branding.favicon` | URL, data URI, or asset path | Empty (embedded image) | No | Branding images used by server-rendered pages. |
| `branding.content.{header,about,privacy,footer,terms}.format` | Enum | Empty (built-in format) | No | Select the format for an operator-authored content extension. |
| `branding.content.{header,about,privacy,footer,terms}.body` | String or language map | Empty | No | Provide localized or shared operator-authored page content. |
| `seo.keywords` | String list | Empty | No | Supply public-page meta keywords. |
| `contact.abuse.email`, `contact.dpo.{name,email}` | String | Empty | No | Set abuse and data-protection contact details. |
| `ssl.enabled` | Boolean | `false` | Yes | Enable the HTTPS listener; startup requires a valid matching certificate unless Let's Encrypt issuance is enabled. |
| `ssl.cert` | File path | Empty | Yes | TLS certificate path. |
| `ssl.min_version` | Enum | `TLS1.2` | Yes | Minimum TLS protocol version. |
| `ssl.letsencrypt.enabled` | Boolean | `false` | No | Enable automatic certificate issuance and renewal. |
| `ssl.letsencrypt.email` | Email address | Address derived from the detected hostname | No | ACME account contact address. |
| `ssl.letsencrypt.challenge` | Enum | `http-01` | No | Select the ACME validation method. |
| `ssl.letsencrypt.staging` | Boolean | `false` | No | Use the ACME staging service. |
| `ssl.letsencrypt.dns_provider` | Provider ID | Empty | No | Select the lego DNS-01 provider. |
| `ssl.letsencrypt.domains` | Hostname list | Empty (resolved hostnames) | No | Limit certificate issuance to the listed hostnames. |
| `limit.read.{requests,window}` | Integer pair | `120`, `60` seconds | No | Sliding-window budget for read requests. |
| `limit.write.{requests,window}` | Integer pair | `10`, `60` seconds | No | Sliding-window budget for write requests. |
| `limit.health.{requests,window}` | Integer pair | `120`, `60` seconds | No | Sliding-window budget for health requests. |
| `limit.strict.{requests,window}` | Integer pair | `10`, `900` seconds | No | Sliding-window budget for strict request classes. |
| `limit.auth_failures.{requests,window,prefix_requests,global_requests}` | Integer fields | `5`, `900`, `20`, `1000` | No | Bound failed-authentication attempts by account prefix and globally. |
| `limit.file_upload.{requests,window}` | Integer pair | `10`, `3600` seconds | No | Sliding-window budget for file uploads. |
| `limit.global_burst` | Integer | `240` | No | Absolute request ceiling across endpoint types for one client identity: per IP when anonymous, per token when authenticated. |
| `limit.max_body_size` | Size | `10MB` | No | Maximum accepted HTTP request body. |
| `limit.{read_timeout,write_timeout,idle_timeout}` | Durations | `30s`, `30s`, `120s` | Graceful | Replace the HTTP server behind its existing listener with updated timeout values. |
| `compression.enabled` | Boolean | `true` | No | Enable HTTP response compression. |
| `compression.level` | Integer | `5` | No | Compression level from 1 through 9. |
| `compression.types` | MIME type list | HTML, CSS, JavaScript, JSON, and SVG | No | Select response content types to compress. |
| `proxy.trusted` | IP/CIDR list | `[]` | No | Add IP addresses or CIDRs to the trusted proxy set. DNS names are invalid. Built-in private and link-local ranges are always trusted. |
| `proxy.ip_header` | HTTP token | `auto` | No | Select `auto` or one HTTP header name of 1–64 token characters. |
| `session.admin.cookie_name`, `session.user.cookie_name` | Cookie name | `admin_session`, `user_session` | No | Name the Server Admin and user session cookies. |
| `session.admin.max_age`, `session.user.max_age` | Integer seconds | `2592000`, `604800` | No | Set absolute session lifetimes (30 days and 7 days). |
| `session.admin.idle_timeout`, `session.user.idle_timeout` | Integer seconds | `86400` | No | Expire sessions after 24 hours of inactivity. |
| `session.extend_on_activity` | Boolean | `true` | No | Extend a session on qualifying activity. |
| `session.secure` | Enum | `auto` | No | Select the Secure-cookie policy. |
| `session.http_only` | Boolean | `true` | No | Prevent JavaScript from reading session cookies. |
| `session.same_site` | Enum | `strict` | No | Set the cookie SameSite policy. |
| `web.csrf.enabled` | Boolean | `true` | No | Enable CSRF checks on server-rendered actions. |
| `web.csrf.secure` | Enum | `auto` | No | Select the CSRF-cookie Secure policy. |
| `web.csrf.exempt_paths` | Path list | Empty | No | List explicitly exempt CSRF paths. |
| `i18n.default_language` | Language code | `en` | No | Set the fallback interface language. |
| `i18n.available_languages` | Language-code list | `[en, es, fr, de, it, ar]` | No | Select languages enabled for the interface. |
| `tracking.{type,id,url}` | String fields | Empty | No | Configure an analytics provider; tracking is opt-in and inactive until `type` is set. |
| `scheduler.timezone` | IANA timezone | `America/New_York` | No | Evaluate scheduled tasks in this timezone. |
| `scheduler.catch_up_window` | Duration | `1h` | No | Run a missed task at startup only when its scheduled time is within this window. |
| `scheduler.{id}.schedule` | Cron or `@every` interval | Per-task schedule in the built-in task list | No | Set the schedule for a built-in scheduled task. |
| `scheduler.{id}.enabled` | Boolean | `true` for skippable tasks | No | Enable a skippable task; required tasks cannot be disabled. |
| `scheduler.{id}.retry_on_fail` | Boolean | Task-specific | No | Enable bounded retry after a task failure. |
| `scheduler.{id}.retry_delay` | Duration | `5m` | No | Set the initial delay between retries when `retry_on_fail` is enabled; retries use exponential backoff. |
| `scheduler.{id}.timeout` | Duration | `1h` | No | Bound one task run; the cluster lock lease is twice this timeout, with a 10-minute minimum. |
| `update.branch` | Enum | `stable` | No | Select `stable`, `beta`, or `devel` updates. |
| `update.auto_install` | Boolean | `false` | No | Install eligible scheduled updates automatically where supported. |
| `update.defer_days` | Integer days | `0` | No | Delay scheduled stable and beta updates. |
| `update.cli_min_version`, `update.agent_min_version` | Version string | Empty (no minimum) | No | Set minimum companion-binary versions advertised by autodiscover. |
| `security.password.min_length` | Integer | `8` | No | Set the minimum password length. |
| `security.password.{require_uppercase,require_lowercase,require_number,require_special}` | Boolean fields | `false` | No | Require the selected password character classes. |
| `security.password.max_age_days`, `security.password.history_count` | Integer | `0` | No | Set password expiry and reuse limits; zero disables each policy. |
| `security.encryption_key` | Secret string | Generated 32-byte key | No | Encrypt sensitive server data at rest; stored only in `secrets.yml`. |
| `security.encryption_key_version` | Integer | `1` | No | Track the at-rest encryption key version; incremented when the key is rotated. |
| `security.account_lockout.{soft_lock_attempts,soft_lock_window,soft_lock_duration,hard_lock_attempts,hard_lock_window,hard_lock_duration,permanent_lock_attempts,permanent_lock_window}` | Integer or duration fields | `5`, `15m`, `15m`, `10`, `1h`, `1h`, `15`, `24h` | No | Configure escalating account lockout thresholds and windows. |
| `security.tokens.default_expiry` | Duration | `0` (none) | No | Apply a default lifetime when a token has no explicit expiry. |
| `security.tokens.max_expiry` | Duration | `365d` | No | Reject tokens that request a longer lifetime. |
| `security.tokens.rotation_reminder` | Duration | `90d` | No | Mark Server Admin tokens when they reach this age. |
| `security.blocklists.{enabled,auto_update,log_blocked}` | Boolean fields | `true` | No | Enable blocklist enforcement, scheduled updates, and rejection logging. |
| `security.blocklists.extra_sources` | Source list | Empty | No | Add operator-managed IP or domain feeds. |
| `security.blocklists.action` | Enum | `reject` | No | Select the action for a blocklist match. |
| `security.blocklists.reject_message` | Text | Empty (translated forbidden message) | No | Override the translated rejection message shown for a blocklist match. |
| `security.ip_block.history_retention_days` | Integer days | `90` | No | Retain released or expired IP-block history. |
| `security.reports.retention_days` | Integer days | `365` | No | Retain closed coordinated-disclosure reports. |
| `data.cve.source` | URL | `https://services.nvd.nist.gov/rest/json/cves/2.0` | No | Select the NVD API used by the daily CVE update task. |
| `data.cve.filter_by_cpe` | Boolean | `false` | No | Keep the complete NVD feed; dependency-to-CPE filtering is not enabled. |
| `data.cve.api_key` | Secret string | Empty | No | Store the NVD API key only in `secrets.yml` to raise the CVE update request limit. If found in `server.yml` or a `server.d/` drop-in, it is moved to `secrets.yml` at startup. |
| `data.trivy.enabled` | Boolean | `false` | No | Enable the optional Trivy vulnerability database update. |
| `data.trivy.source` | OCI image reference | `ghcr.io/aquasecurity/trivy-db:2` | No | Select the Trivy database OCI artifact. |
| `user.registration.require_email_verification` | Boolean | `true` | No | Require a verified e-mail; verification is automatic when SMTP is unavailable. |
| `user.registration.mode` | Enum | `open` | No | Set registration policy: `open` or `private`. |
| `user.registration.invite_expiration` | Duration enum | `7d` | No | Set user-invite lifetime (`1h`, `6h`, `24h`, `48h`, or `7d`). |
| `user.roles.available` | Role list | `admin`, `moderator`, `user` | No | Set the available regular-user roles. |
| `user.roles.default` | Role | `user` | No | Assign the default regular-user role. |
| `user.profile.{allow_display_name,allow_avatar,allow_bio}` | Boolean fields | `true` | No | Allow users to set the listed profile fields. |
| `org.creation.mode` | Enum | `open` | No | Select organization creation policy. |
| `org.invites.expiration_days` | Integer days | `7` | No | Set organization invite lifetime (`1`, `7`, `14`, or `30`). |
| `org.tokens.{expiration_days,max_expiry_days}` | Integer days | `90`, `365` | No | Set default and maximum organization token lifetimes. |
| `org.profile.default_visibility` | Enum | `public` | No | Set default organization profile visibility. |
| `org.members.default_role` | Role | `member` | No | Set the default role for new members. |
| `org.members.{require_2fa,allow_invites}` | Boolean fields | `false`, `true` | No | Require member 2FA and allow organization invitations. |
| `features.custom_domains.{max_domains_per_user,max_domains_per_org}` | Integer | `5`, `20` | No | Limit custom domains per account or organization. |
| `features.custom_domains.{require_ssl,allow_apex,allow_subdomain}` | Boolean fields | `true` | No | Require SSL and permit apex or subdomain use. |
| `features.custom_domains.allow_wildcard` | Boolean | `false` | No | Permit wildcard custom domains. |
| `features.custom_domains.verification_ttl` | Duration | `24h` | No | Set the custom-domain verification-token lifetime. |
| `features.custom_domains.{reserved,blocked_patterns}` | String lists | `localhost`, `*.local`, `*.test`, `*.example`, `*.invalid`; `.*\\.(gov|mil|edu)$` | No | Reject reserved names and government, military, or education domains. |
| `notify.retention_days` | Integer days | `30` | No | Retain in-app notifications for this many days. |
| `notify.webui.{position,duration,warning_duration}` | String or integer fields | `top-right`, `3`, `5` | No | Set notification placement and display durations. |
| `notify.email.{from_name,from_email}` | String | Empty | No | Set the default email sender identity. |
| `notify.email.events_{event}` | Event-to-boolean map | Event-specific | No | Enable or disable each documented email notification event. |
| `notify.email.{smtp_host,smtp_port,smtp_username,smtp_tls}` | String or integer fields | Empty, `587`, empty, `auto` | No | Configure SMTP connection and transport; the password is a secret and is documented separately. |
| `metrics.{enabled,include_system,include_runtime}` | Boolean fields | `true` | No | Enable metrics and select system/runtime collectors. |
| `metrics.root.enabled` | Boolean | `true` | No | Mount root metric aliases. |
| `metrics.allow_unauthenticated` | Boolean | `false` | No | Allow unauthenticated metrics access on a trusted network. |
| `metrics.{duration_buckets,size_buckets}` | Number lists | Built-in histogram buckets | No | Set histogram buckets for request durations and sizes. |
| `geoip.{deny_countries,allow_countries}` | Country-code lists | Empty | No | Select country allow and deny rules. |
| `geoip.{unknown_behavior,tor_behavior}` | Enum | `allow` | No | Choose behavior for unknown locations and Tor traffic. |
| `geoip.{content_restrictions,presets}` | String-list maps | Empty | No | Configure content restrictions by country and named preset. |
| `tor.binary`, `tor.contact_email` | Path or string | Empty (auto-detect binary) | Graceful | Select the Tor executable and optional contact address. |
| `tor.expose` | Boolean | `false` | Graceful | Publish the onion address on public surfaces. |
| `tor.{use_network,allow_user_preference}` | Boolean fields | `false`, `true` | Graceful | Configure outbound Tor routing and user preference controls. |

Tor circuit, stream, logging, bandwidth, introduction-point, port, and timeout
values are fixed by the application rather than configuration keys: 32
circuits pending, 60-second startup and circuit-build timeouts, a 180-second
bootstrap timeout, safe logging, 100 streams per circuit with circuit closure
at the limit, a 1 MB/s rate with a 2 MB/s burst, a 100 GB monthly cap, three
introduction points, and virtual port 80.

| `i2p.enabled` | Boolean | `false` outside application containers; `true` inside | No | Enable the I2P eepsite. |
| `i2p.expose` | Boolean | `false` | No | Publish the I2P address on public surfaces. |
| `i2p.binary` | File path | Empty (auto-detect executable) | No | Select the `i2pd` executable. |
| `i2p.sam_address` | Host and port or empty | Empty | No | Opt in to an external I2P SAM bridge when no local `i2pd` binary is available. |
| I2P tunnel, signature, and bootstrap values | Fixed values | Port `80`, tunnel lengths `3`, quantities `5`, signature `7`, timeout `300` seconds | Not configurable | The application uses these values internally. |
| `backup.encryption.enabled` | Boolean | `false` | No | Indicate that an encrypted-backup password is configured; the password itself is secret. |
| `backup.retention.{max_backups,keep_weekly,keep_monthly,keep_yearly,max_total_size}` | Integer or size | `1`, `0`, `0`, `0`, `10%` | No | Set backup retention count and total-size cap. |
| `restore.{max_archive_size,max_expanded_size,max_files,max_path_length}` | Size strings or integers | `20GB`, `50GB`, `1000000`, `4096` | No | Bound archive size, expansion, file count, and path length during restore. |
| `compliance.{gdpr,ccpa,hipaa,soc2,pci_dss,iso27001,fedramp,lgpd,pipeda,appi,pdpa}` | Boolean fields | `false` | No | Enable named compliance baselines; the strictest enabled baseline applies. |
| `privacy.hash_report_ips` | Boolean | `true` | No | Hash IP addresses stored with user reports. |
| `privacy.data.{sold,stored_on_server}` | Boolean fields | `false`, `true` | No | Declare data-sale and server-storage policy for privacy notices. |
| `privacy.data.sharing` | Sharing-rule list | Built-in analytics, email, and user-initiated disclosures | No | Describe the conditions and data shared with third parties. |
| `privacy.cookies.preferences_enabled`, `privacy.cookies.analytics_enabled` | Boolean | `true` | No | Offer the preferences and analytics cookie categories; essential cookies are always on and have no configuration key. |
| `privacy.retention.{period,export_available,deletion_available}` | String and Boolean fields | Built-in retention statement, `true`, `true` | No | Publish retention, export, and deletion information. |
| `privacy.third_party.services` | Service list | Empty | No | List third-party services, purpose, data sent, and policy URL. |
| `privacy.consent.{message,message_if_sold,policy_text,policy_url,policy_version,buttons_decline,buttons_accept,position,show_preferences,preferences_text,show_until_acknowledged}` | String or Boolean fields | Built-in consent copy; policy `Privacy Policy`, `/server/privacy`, version `1`; buttons `Decline` and `I Agree`; `bottom`; enabled | No | Configure consent-banner text, privacy-policy link and version, button labels, position, preferences link, and display behavior. |
| `page.contact.{enabled,captcha,captcha_site_key,success_message}` | Boolean or string fields | `true`, `simple`, empty, built-in success text | No | Configure the public contact form and its CAPTCHA presentation. |
| `page.contact.captcha_secret_key` | Secret string | Empty | No | Store the reCAPTCHA or hCaptcha secret in `secrets.yml`; ignored for the built-in simple challenge. |
| `page.contact.antispam.{honeypot,min_fill_seconds,max_age_seconds,per_ip,per_email,global,window}` | Boolean, integer, or duration fields | `true`, `3`, `43200`, `5`, `3`, `60`, `1h` | No | Configure the hidden-field check, form-token lifetime, and per-IP, per-email, and global submission limits. |
| `page.contact.antispam.{max_links,reject_markup,blocked_words,blocked_email_domains}` | Integer, Boolean, or string-list fields | `10`, `true`, empty, empty | No | Limit links and reject markup, selected message terms, or sender email domains. |
| `page.contact.antispam.{strikes,ban_hours,review_min_seconds,review_max_seconds,duplicate_window_hours}` | Integer fields | `3`, `24`, `2`, `900`, `24` | No | Configure strike bans, review-token timing, and duplicate-submission detection. |
| `page.help.content`, `page.help.mcp` | Markdown strings | Empty | No | Supply the localized help-page content and project MCP description. |
| `cluster.{node_id,display_name,public_url}` | String fields | Generated identity values | No | Identify this node in the cluster. |
| `cluster.prune_after` | Duration (`m`, `h`, or `d`) or `0` | `1h` | No | Shared cluster setting; remove nodes that stop heartbeating after this duration. Values below `1m` or invalid values use `1h`; `0` disables automatic pruning. |
| `web.ui.theme` | Enum | `dark` | No | Set the default UI theme (`dark`, `light`, or `auto`). |
| `web.ui.accent` | Color | Empty | No | Set the optional accent color. |
| `web.cors` | Origin configuration | `*` | No | Configure cross-origin access; `*` continues origin resolution by default and an empty value disables CORS. |
| `web.security.keyservers` | URL list | Empty | No | Publish to the listed public keyservers; empty publishes nowhere. |

| `web.security.policy` | Markdown string, at most 65,536 bytes | Empty (built-in disclosure policy) | No | Replace the full public disclosure policy. Empty or whitespace resets to the localized built-in policy. Edit at `/server/{admin_path}/security/policy`; this shared setting is replicated across the cluster. `{app_name}` and `{fqdn}` placeholders are expanded on public page and API responses. |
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

The privacy page's collection, usage, and security text is built into Caslink
and is not configurable under `privacy`. Operators can add project-
specific text through `branding.content.privacy`.

### External identity providers

OIDC, LDAP, and SAML settings are hot-reloaded when saved through the admin
panel. Provider lists are keyed by `name`. The family switch and a provider's
`enabled` switch must both be on. Credential values are write-only and live in
`secrets.yml`; the tables show their presence as a secret, never a value.

#### OIDC

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `auth.oidc.enabled` | Boolean | `false` | No | Enable OIDC providers as a family. |
| `auth.oidc.providers` | Provider list | Empty | No | Named OIDC provider definitions. |
| `auth.oidc.providers[].name` | String | Required | No | Stable lowercase provider slug used in login routes. |
| `auth.oidc.providers[].enabled` | Boolean | `true` | No | Enable this provider when the family is enabled. |
| `auth.oidc.providers[].display_name` | String | Empty | No | Label shown on the sign-in page. |
| `auth.oidc.providers[].issuer` | URL | Required | No | OIDC issuer used for discovery and token validation. |
| `auth.oidc.providers[].client_id` | String | Required | No | Client identifier registered with the identity provider. |
| `auth.oidc.providers[].client_secret` | Secret string | Empty | No | Client credential stored encrypted in `secrets.yml`. |
| `auth.oidc.providers[].scopes` | String list | `openid`, `profile`, `email`, `groups` | No | Requested identity and group claims. |
| `auth.oidc.providers[].auto_register` | Boolean | `false` | No | Create a regular-user account on first login when multi-user is enabled. |
| `auth.oidc.providers[].claims_mapping.{username,email,name,groups}` | String | `preferred_username`, `email`, `name`, `groups` | No | Map token claims to account fields and groups. |
| `auth.oidc.providers[].username_resolution.mode` | Enum | `prompt_on_first_login` | No | Resolve new-account username conflicts by prompting or rejecting. |
| `auth.oidc.providers[].username_resolution.allow_custom_on_first_login` | Boolean | `true` | No | Allow a new account to select a username during first login. |
| `auth.oidc.providers[].admin_groups` | String list | Empty | No | Groups that grant Server Admin access; no external group grants admin by default. |
| `auth.oidc.providers[].role_mapping.{admin,moderator,user}` | String lists | Empty | No | Map groups to regular-user roles; no groups are mapped by default and the highest matching role wins. |
| `auth.oidc.providers[].pkce` | Boolean | `true` (required) | No | Require S256 PKCE for authorization-code login. |
| `auth.oidc.providers[].use_state` | Boolean | `true` (required) | No | Require per-request state for CSRF protection. |
| `auth.oidc.providers[].use_nonce` | Boolean | `true` (required) | No | Require per-request nonce for replay protection. |
| `auth.oidc.providers[].discovery_cache_ttl` | Duration | `1h` | No | Cache issuer discovery metadata. |
| `auth.oidc.providers[].clock_skew` | Duration | `2m` | No | Allowed clock skew when validating ID-token times. |
| `auth.oidc.providers[].token_refresh_interval` | Duration | `15m` | No | Refresh cadence for long-lived sessions; `0` disables refresh. |
| `auth.oidc.providers[].rp_initiated_logout` | Boolean | `true` | No | When enabled and discovery advertises a safe `end_session_endpoint`, local logout redirects to the IdP with `id_token_hint` and the fixed `{base_url}/server/auth/login` return URI; register that URI with the IdP. When disabled or the endpoint is absent, only the local session ends. |
| `auth.oidc.providers[].backchannel_logout` | Boolean | `false` | No | Enable the OIDC back-channel logout receiver. |
| `auth.oidc.providers[].revoke_sessions_on_delete` | Boolean | `true` | No | Revoke this provider's active sessions when it is removed. |

#### LDAP

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `auth.ldap.enabled` | Boolean | `false` | No | Enable LDAP providers as a family. |
| `auth.ldap.providers` | Provider list | Empty | No | Named LDAP provider definitions. |
| `auth.ldap.providers[].name` | String | Required | No | Stable lowercase provider slug used in login routes. |
| `auth.ldap.providers[].enabled` | Boolean | `true` | No | Enable this provider when the family is enabled. |
| `auth.ldap.providers[].display_name` | String | Empty | No | Label shown on the sign-in page. |
| `auth.ldap.providers[].server` | URL | Required | No | LDAP or LDAPS server address. |
| `auth.ldap.providers[].bind_dn` | String | Empty | No | Service-account DN used for directory searches. |
| `auth.ldap.providers[].bind_password` | Secret string | Empty | No | Bind credential stored encrypted in `secrets.yml`. |
| `auth.ldap.providers[].base_dn` | String | Required | No | Directory subtree searched for users. |
| `auth.ldap.providers[].user_filter` | LDAP filter | Required | No | Search filter containing the `{username}` substitution. |
| `auth.ldap.providers[].auto_register` | Boolean | `false` | No | Create a regular-user account on first login when multi-user is enabled. |
| `auth.ldap.providers[].attributes.{username,email,name,groups}` | String | `uid`, `mail`, `cn`, `memberOf` | No | Map directory attributes to account fields and groups. |
| `auth.ldap.providers[].attributes.unique_id` | String | `entryUUID` | No | Immutable LDAP entry attribute stored as `external_id`; use the directory's stable identifier (for example, `objectGUID` for Active Directory). Binary `objectGUID` values are normalized to lowercase UUIDs, and missing values fail authentication as a provider configuration error. |
| `auth.ldap.providers[].username_resolution.mode` | Enum | `prompt_on_first_login` | No | Resolve new-account username conflicts by prompting or rejecting. |
| `auth.ldap.providers[].username_resolution.allow_custom_on_first_login` | Boolean | `true` | No | Allow a new account to select a username during first login. |
| `auth.ldap.providers[].admin_groups` | String list | Empty | No | Directory group DNs that grant Server Admin access; none are mapped by default. |
| `auth.ldap.providers[].role_mapping.{admin,moderator,user}` | String lists | Empty | No | Map directory groups to regular-user roles; no groups are mapped by default and the highest matching role wins. |
| `auth.ldap.providers[].tls_mode` | Enum | `starttls` | No | Transport mode: `ldaps`, `starttls`, or `none` (local only for plaintext). |
| `auth.ldap.providers[].tls_verify` | Boolean | `true` | No | Verify the directory server certificate. |
| `auth.ldap.providers[].connect_timeout` | Duration | `5s` | No | Connection-establishment timeout. |
| `auth.ldap.providers[].request_timeout` | Duration | `10s` | No | Bind and search request timeout. |
| `auth.ldap.providers[].pool.max_conns` | Integer | `10` | No | Maximum service-account connections in the pool. |
| `auth.ldap.providers[].pool.max_idle` | Integer | `5` | No | Maximum idle connections kept in the pool. |
| `auth.ldap.providers[].pool.reconnect` | Boolean | `true` | No | Retry against the next server after connection failure. |
| `auth.ldap.providers[].failover_servers` | URL list | Empty | No | Additional directory servers tried in order. |
| `auth.ldap.providers[].follow_referrals` | Boolean | `false` | No | Follow LDAP referrals returned by the directory. |
| `auth.ldap.providers[].page_size` | Integer | `500` | No | Maximum entries per paged LDAP search response. |
| `auth.ldap.providers[].nested_groups` | Boolean | `false` | No | Resolve nested group memberships where supported. |
| `auth.ldap.providers[].bind_failure_backoff` | Duration | `30s` | No | Backoff window after a service-account bind failure. |

#### SAML

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `auth.saml.enabled` | Boolean | `false` | No | Enable SAML providers as a family. |
| `auth.saml.providers` | Provider list | Empty | No | Named SAML provider definitions. |
| `auth.saml.providers[].name` | String | Required | No | Stable lowercase provider slug used in login routes. |
| `auth.saml.providers[].enabled` | Boolean | `true` | No | Enable this provider when the family is enabled. |
| `auth.saml.providers[].display_name` | String | Empty | No | Label shown on the sign-in page. |
| `auth.saml.providers[].idp_metadata_url` | URL | One of metadata URL or XML is required | No | URL from which IdP metadata is fetched. |
| `auth.saml.providers[].idp_metadata_xml` | XML string | One of metadata URL or XML is required | No | Inline IdP metadata; mutually exclusive with the URL. |
| `auth.saml.providers[].sp_entity_id` | URL | FQDN-derived | No | Service-provider entity identifier advertised to the IdP. |
| `auth.saml.providers[].acs_url` | URL | FQDN-derived | No | Assertion Consumer Service endpoint. |
| `auth.saml.providers[].auto_register` | Boolean | `false` | No | Create a regular-user account on first login when multi-user is enabled. |
| `auth.saml.providers[].attribute_mapping.{username,email,name,groups}` | String | SAML standard attributes | No | Map assertion attributes to account fields and groups. |
| `auth.saml.providers[].attribute_mapping.external_id` | String | Empty (persistent NameID) | No | Stable external ID attribute; required when NameID is transient or email. |
| `auth.saml.providers[].username_resolution.mode` | Enum | `prompt_on_first_login` | No | Resolve new-account username conflicts by prompting or rejecting. |
| `auth.saml.providers[].username_resolution.allow_custom_on_first_login` | Boolean | `true` | No | Allow a new account to select a username during first login. |
| `auth.saml.providers[].admin_groups` | String list | Empty | No | Groups that grant Server Admin access; no external group grants admin by default. |
| `auth.saml.providers[].role_mapping.{admin,moderator,user}` | String lists | Empty | No | Map assertion groups to regular-user roles; no groups are mapped by default and the highest matching role wins. |
| `auth.saml.providers[].nameid_format` | String | Persistent NameID URI | No | Requested SAML subject identifier format. |
| `auth.saml.providers[].sign_requests` | Boolean | `true` | No | Sign SP AuthnRequest and logout requests. |
| `auth.saml.providers[].clock_skew` | Duration | `2m` | No | Allowed clock skew when validating assertion times. |
| `auth.saml.providers[].cert_expiry_days` | Integer | `3650` | No | Validity in days for an auto-generated SP certificate. |
| `auth.saml.providers[].auto_generate_cert` | Boolean | `true` | No | Create and rotate a self-signed SP certificate automatically. |
| `auth.saml.providers[].sp_cert_path`, `auth.saml.providers[].sp_key_path` | Paths | Empty | No | Optional operator-supplied SP certificate and key paths. Relative paths resolve under `{config_dir}/ssl/`; absolute paths are used as supplied. |
| `auth.saml.providers[].sp_private_key_pem` | Secret string | Generated when `auto_generate_cert` is enabled | No | Store the generated SP private key encrypted in `secrets.yml` as `enc:v1:`; with automatic certificate generation disabled, the operator-supplied key remains at `sp_key_path`. |
| `auth.saml.providers[].sp_private_key_pem_next` | Secret string | Empty | No | Staged SP private key, encrypted in `secrets.yml` as `enc:v1:` during the seven-day certificate overlap; shared through `srv_secrets` in Cluster Mode. |
| `auth.saml.providers[].sp_certificate_pem` | PEM string | Generated when `auto_generate_cert` is enabled | No | Current public SP certificate; shared configuration and never a secret. |
| `auth.saml.providers[].sp_certificate_pem_next` | PEM string | Empty | No | Staged public SP certificate published alongside the current certificate during rotation; shared configuration and never a secret. |
| `auth.saml.providers[].sp_promote_at` | RFC 3339 UTC timestamp | Empty | No | Time when the staged SAML keypair can be promoted, seven days after staging; shared configuration. |
| `auth.saml.providers[].slo_enabled` | Boolean | `true` | No | Enable SP-initiated and IdP-initiated single logout. |
| `auth.saml.providers[].idp_slo_url` | URL | Empty | No | IdP single-logout endpoint. |
| `auth.saml.providers[].allow_idp_initiated` | Boolean | `false` | No | Accept unsolicited IdP-initiated login assertions. |

The example configuration uses explicit group names and distinguished names;
they are not built-in mappings. Providers have no well-known settings; the
`/server/{admin_path}/web/well-known` page edits only the documented
`web.security.*` and contact inputs.

Operator-supplied SAML files must be regular, non-symlink files. At startup,
Caslink repairs the private-key file to mode `0600` and the service-user owner;
the certificate may use mode `0644`. A missing, unreadable, or mismatched file
disables only that provider, records an admin notice, and leaves the server and
other sign-in methods available.

### Contact addresses

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `contact.admin.email` | Email address | `webmaster@{fqdn}` | No | Server-internal recipient; the first Server Admin's e-mail replaces it on first install, and empty uses the built-in fallback. |
| `contact.security.email` | Email address | `security@{fqdn}` | No | RFC 2142 security contact address. |
| `contact.general.email` | Email address | `""` | No | General contact address; empty means no public general address. |

### Additional configuration key entries

The following entries complete the key-level catalog for settings not grouped in the tables above. Defaults and meanings follow the PART 5 Configuration Key Reference in AI.md.

#### `backup.*`

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `backup.encryption.password` | Secret string | `""` | No | Backup encryption password (secret); setting it turns encryption on |

#### `branding.*`

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|

#### `cli.*`

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `cli.binary_download.dir` | Directory path | `{data_dir}/cli` | No | Directory holding the release files the server distributes. |
| `cli.binary_download.require_auth` | Boolean | `false` | No | `true`: the CLI binary download needs an `Authorization: Bearer` token; `false`: it is public |

#### `contact.*`

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `contact.admin.webhooks_telegram` | URL | `""` | No | Telegram webhook URL for admin contact messages; the URL and generated signing secret are stored in `secrets.yml` |
| `contact.admin.webhooks_discord` | URL | `""` | No | Discord webhook URL for admin contact messages; the URL and generated signing secret are stored in `secrets.yml` |
| `contact.admin.webhooks_slack` | URL | `""` | No | Slack webhook URL for admin contact messages; the URL and generated signing secret are stored in `secrets.yml` |
| `contact.admin.webhooks_generic` | URL | `""` | No | Generic webhook URL for admin contact messages; the URL and generated signing secret are stored in `secrets.yml` |
| `contact.security.webhooks_telegram` | URL | `""` | No | Telegram webhook URL for security contact messages; the URL and generated signing secret are stored in `secrets.yml` |
| `contact.security.webhooks_discord` | URL | `""` | No | Discord webhook URL for security contact messages; the URL and generated signing secret are stored in `secrets.yml` |
| `contact.security.webhooks_slack` | URL | `""` | No | Slack webhook URL for security contact messages; the URL and generated signing secret are stored in `secrets.yml` |
| `contact.security.webhooks_generic` | URL | `""` | No | Generic webhook URL for security contact messages; the URL and generated signing secret are stored in `secrets.yml` |
| `contact.abuse.webhooks_telegram` | URL | `""` | No | Telegram webhook URL for abuse contact messages; the URL and generated signing secret are stored in `secrets.yml` |
| `contact.abuse.webhooks_discord` | URL | `""` | No | Discord webhook URL for abuse contact messages; the URL and generated signing secret are stored in `secrets.yml` |
| `contact.abuse.webhooks_slack` | URL | `""` | No | Slack webhook URL for abuse contact messages; the URL and generated signing secret are stored in `secrets.yml` |
| `contact.abuse.webhooks_generic` | URL | `""` | No | Generic webhook URL for abuse contact messages; the URL and generated signing secret are stored in `secrets.yml` |
| `contact.general.webhooks_telegram` | URL | `""` | No | Telegram webhook URL for general contact messages; the URL and generated signing secret are stored in `secrets.yml` |
| `contact.general.webhooks_discord` | URL | `""` | No | Discord webhook URL for general contact messages; the URL and generated signing secret are stored in `secrets.yml` |
| `contact.general.webhooks_slack` | URL | `""` | No | Slack webhook URL for general contact messages; the URL and generated signing secret are stored in `secrets.yml` |
| `contact.general.webhooks_generic` | URL | `""` | No | Generic webhook URL for general contact messages; the URL and generated signing secret are stored in `secrets.yml` |

#### `db.*`

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `db.replicas` | List | `[]` | Yes | Per-node downstream replica connections; each entry needs a stable kebab-case or snake_case `name`, `driver`, and `url`. The name `publisher` is reserved for the publisher health check. `read_only` prevents application writes; the replication worker still needs database write permission. An optional replica `sync: false` excludes that replica from stream events and acknowledgements |
| `db.sync.enabled` | Boolean | `true` | Yes | Enables Mixed Mode synchronization for replicas on a remote shared primary; local SQLite has no Mixed Mode |
| `db.sync.interval` | Duration | `5s` | Yes | Publisher/replica polling interval; failed events use exponential retry up to five minutes |
| `db.pool.max_open` | Integer | `25` | Yes | Max open connections |
| `db.pool.max_idle` | Integer | `5` | Yes | Max idle connections |
| `db.pool.max_lifetime` | Duration | `5m` | Yes | Max connection lifetime |
| `db.pool.max_idle_time` | Duration | `1m` | Yes | Max idle time before close |

#### `debug.*`

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `debug.pprof` | Boolean | `true` | No | Serve pprof under `/debug/pprof/` in debug mode |
| `debug.log_queries` | Boolean | `true` | No | Log SQL queries in debug mode |
| `debug.log_cache` | Boolean | `true` | No | Log cache operations in debug mode |
| `debug.log_bodies` | Boolean | `false` | No | Log request and response bodies in debug mode |
| `debug.max_body_log_size` | Size | `10KB` | No | Largest body logged |
| `debug.block_profile_rate` | Integer | `1` | No | Block profile rate (0 = off) |
| `debug.mutex_profile_fraction` | Integer | `1` | No | Mutex profile fraction (0 = off) |
| `debug.runtime_endpoints` | Boolean | `true` | No | Serve runtime endpoints in debug mode |

#### `import.*`

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `import.max_archive_size` | Size | `1G` | No | Largest archive accepted by a user-facing import (only when IDEA.md declares one) |
| `import.max_expanded_size` | Size | `4G` | No | Largest total expanded size of an import |
| `import.max_files` | Integer | `10000` | No | Most files in an import archive |
| `import.max_file_size` | Size | `512M` | No | Largest single extracted file |
| `import.max_ratio` | Integer | `100` | No | Largest expanded-to-compressed ratio (100 = 100:1) |

#### `limit.*`

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `limit.max_active_requests` | Integer (auto by default) | `CPU-scaled` | No | Optional concurrency override; omitted, it is `max(32, min(4096, logical CPUs × 64))` |

#### `log.*`

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `log.custom` | String | `""` | No | Format string used when a kind's `type` is `custom` |
| `log.rotate` | Enum | `weekly,50MB` | No | Rotation policy for every log: `{daily\|weekly\|monthly}[,{size}]` |
| `log.keep` | String | `none` | No | Rotated files kept; `none` keeps what the rotation policy leaves |
| `log.compress` | Boolean | `false` | No | Compress rotated archives with gzip; this is the default for every log kind |
| `log.audit.compress` | Boolean or empty | Empty (inherits `log.compress`) | No | Override compression for audit archives with `true` or `false`; empty follows the global setting |

#### `metrics.*`

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `metrics.loki.url` | URL | `""` | No | Loki push URL; empty = no Loki forwarding |
| `metrics.loki.token.push` | Secret string | `""` | No | Bearer token sent to Loki on every push (set by the operator, never generated) |
| `metrics.loki.token.pull` | Secret string | `""` | No | Token that protects `/server/metrics/loki` (generated into `secrets.yml` when unset) |
| `metrics.loki.enabled` | Boolean | `false` | No | Forward logs to Loki; requires a valid `metrics.loki.url` |
| `metrics.loki.debug` | Boolean | `false` | No | true also forwards the debug stream to this sink only |
| `metrics.loki.tenant` | String | `""` | No | Loki tenant ID (`X-Scope-OrgID`) |
| `metrics.loki.username` | Secret string | `""` | No | Basic-authentication username, stored in `secrets.yml` |
| `metrics.loki.password` | Secret string | `""` | No | secret for Basic authentication |
| `metrics.loki.environment` | String | `""` | No | Value of the `environment` label |
| `metrics.prometheus.token` | Secret string | `""` | No | Per-service bearer tokens - generated into secrets.yml when unset |
| `metrics.grafana.token` | Secret string | `""` | No | Bearer token for Grafana scrapes (secret) |

#### `notify.*`

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `notify.email.smtp_password` | Secret string | `""` | No | SMTP password, stored in `secrets.yml` |
| `notify.database_error.enabled` | Boolean | `true` | No | Notify on repeated database errors |
| `notify.database_error.failures` | Integer | `3` | No | Failures before notifying |
| `notify.database_error.repeat` | Duration | `24h` | No | Minimum time between repeats |
| `notify.disk_low.enabled` | Boolean | `true` | No | Notify when free disk space is low |
| `notify.disk_low.threshold_percent` | Percentage | `85` | No | Used-space percent that triggers it |
| `notify.disk_low.repeat` | Duration | `24h` | No | Minimum time between repeats |
| `notify.email.events_startup` | Boolean | `false` | No | E-mail on startup |
| `notify.email.events_shutdown` | Boolean | `false` | No | E-mail on shutdown |
| `notify.email.events_backup_complete` | Boolean | `false` | No | E-mail on backup complete |
| `notify.email.events_backup_failed` | Boolean | `true` | No | E-mail on backup failed |
| `notify.email.events_ssl_expiring` | Boolean | `true` | No | E-mail on ssl expiring |
| `notify.email.events_ssl_renewed` | Boolean | `false` | No | E-mail on ssl renewed |
| `notify.email.events_ssl_renewal_failed` | Boolean | `true` | No | E-mail on ssl renewal failed |
| `notify.email.events_login_alert` | Boolean | `true` | No | E-mail on login alert |
| `notify.email.events_security_alert` | Boolean | `true` | No | E-mail on security alert |
| `notify.email.events_scheduler_error` | Boolean | `true` | No | E-mail on scheduler error |
| `notify.email.events_password_changed` | Boolean | `true` | No | E-mail on password changed |
| `notify.email.events_token_regenerated` | Boolean | `true` | No | E-mail on token regenerated |
| `notify.email.events_update_available` | Boolean | `false` | No | E-mail on update available |
| `notify.email.events_update_installed` | Boolean | `true` | No | E-mail on update installed |
| `notify.email.events_update_failed` | Boolean | `true` | No | E-mail on update failed |
| `notify.email.events_update_staged` | Boolean | `true` | No | E-mail on update staged |
| `notify.email.events_welcome` | Boolean | `true` | No | E-mail on welcome |
| `notify.email.ssl_expiring_days` | Integer | `7` | No | Largest urgent rung that is e-mailed: 7, 3 or 1 |

#### `output.*`

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `output.color` | Color | `auto` | No | Color of the server's own terminal output: `auto`, or any truthy or falsey value (`--color`, `{PROJECT_NAME}_OUTPUT_COLOR`); a non-empty `NO_COLOR` overrides it (PART 8) |
| `output.emoji` | Boolean or automatic | unset | No | Truthy or falsey forces emojis on or off; unset is automatic (`{PROJECT_NAME}_OUTPUT_EMOJI`); a non-empty `NO_COLOR` overrides it (PART 8) |

#### `page.*`

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|

#### `privacy.*`

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|

#### `scheduler.*`

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `scheduler.geoip_update.enabled` | Boolean | `true` | No | Run the geoip update task |
| `scheduler.geoip_update.schedule` | Cron expression or interval | Random minute on Sunday from 03:00 to 05:59, persisted at first run | No | Cron expression or `@every {duration}` |
| `scheduler.geoip_update.retry_on_fail` | Boolean | `true` | No | Retry the geoip update task after a failure |
| `scheduler.geoip_update.retry_delay` | Duration | `1h` | No | Wait before the retry |
| `scheduler.blocklist_update.enabled` | Boolean | `true` | No | Run the blocklist update task |
| `scheduler.blocklist_update.schedule` | Cron expression or interval | Random minute from 03:00 to 05:59, persisted at first run | No | Cron expression or `@every {duration}` |
| `scheduler.blocklist_update.retry_on_fail` | Boolean | `true` | No | Retry the blocklist update task after a failure |
| `scheduler.blocklist_update.retry_delay` | Duration | `1h` | No | Wait before the retry |
| `scheduler.cve_update.enabled` | Boolean | `true` | No | Run the cve update task |
| `scheduler.cve_update.schedule` | Cron expression or interval | Random minute from 03:00 to 05:59, persisted at first run | No | Cron expression or `@every {duration}` |
| `scheduler.cve_update.retry_on_fail` | Boolean | `true` | No | Retry the cve update task after a failure |
| `scheduler.cve_update.retry_delay` | Duration | `5m` | No | Wait before the retry |
| `scheduler.log_rotation.enabled` | Boolean | `true` | No | Run the log rotation task |
| `scheduler.log_rotation.schedule` | Cron expression or interval | `"0 0 * * *"` | No | Cron expression or `@every {duration}` |
| `scheduler.session_cleanup.enabled` | Boolean | `true` | No | Run the session cleanup task |
| `scheduler.session_cleanup.schedule` | Cron expression or interval | `"@every 15m"` | No | Cron expression or `@every {duration}` |
| `scheduler.token_cleanup.enabled` | Boolean | `true` | No | Run the token cleanup task |
| `scheduler.token_cleanup.schedule` | Cron expression or interval | `"@every 15m"` | No | Cron expression or `@every {duration}` |
| `scheduler.backup_daily.enabled` | Boolean | `true` | No | Run the backup daily task |
| `scheduler.backup_daily.schedule` | Cron expression or interval | `"0 2 * * *"` | No | Cron expression or `@every {duration}` |
| `scheduler.ssl_renewal.enabled` | Boolean | `true` | No | Run the ssl renewal task |
| `scheduler.ssl_renewal.schedule` | Cron expression or interval | `"0 3 * * *"` | No | Cron expression or `@every {duration}` |
| `scheduler.healthcheck_self.enabled` | Boolean | `true` | No | Run the healthcheck self task |
| `scheduler.healthcheck_self.schedule` | Cron expression or interval | `"@every 5m"` | No | Cron expression or `@every {duration}` |
| `scheduler.tor_health.enabled` | Boolean | `true` | No | Run the tor health task |
| `scheduler.tor_health.schedule` | Cron expression or interval | `"@every 10m"` | No | Cron expression or `@every {duration}` |
| `scheduler.update_check.schedule` | Cron expression or interval | Random minute from 03:00 to 05:59, persisted at first run | No | Cron expression or `@every {duration}` |
| `scheduler.update_check.enabled` | Boolean | `true` | No | Run the update check task |
| `scheduler.public_ip_refresh.schedule` | Cron expression or interval | `"@every 12h"` | No | Cron expression or `@every {duration}` |
| `scheduler.public_ip_refresh.enabled` | Boolean | `true` | No | Run the public ip refresh task |
| `scheduler.keyserver_retry.schedule` | Cron expression or interval | `"@every 15m"` | No | Cron expression or `@every {duration}` |
| `scheduler.keyserver_retry.enabled` | Boolean | `true` | No | Run the keyserver retry task |
| `scheduler.backup_hourly.schedule` | URL | `"@hourly"` | No | Cron expression or `@every {duration}` |
| `scheduler.backup_hourly.enabled` | Boolean | `false` | No | Run the backup hourly task |
| `scheduler.custom_domain_verification.enabled` | Boolean | `true` | No | Run the custom domain verification task |
| `scheduler.custom_domain_verification.schedule` | Cron expression or interval | `"*/15 * * * *"` | No | Cron expression or `@every {duration}` |
| `scheduler.custom_domain_verification.description` | Cron expression or interval | `"Retry pending domain verifications"` | No | Task description shown on the admin Scheduler page |
| `scheduler.custom_domain_ssl_renewal.enabled` | Boolean | `true` | No | Run the custom domain ssl renewal task |
| `scheduler.custom_domain_ssl_renewal.schedule` | Cron expression or interval | `"0 4 * * *"` | No | Cron expression or `@every {duration}` |
| `scheduler.custom_domain_cleanup.enabled` | Boolean | `true` | No | Run the custom domain cleanup task |
| `scheduler.custom_domain_cleanup.schedule` | Cron expression or interval | `"0 5 * * *"` | No | Cron expression or `@every {duration}` |
| `scheduler.custom_domain_cleanup.description` | Cron expression or interval | `"Remove unverified domains after TTL"` | No | Task description shown on the admin Scheduler page |
| `scheduler.database_check.enabled` | Boolean | `true` | No | Run the database check task |
| `scheduler.database_check.schedule` | Cron expression or interval | `"@every 1m"` | No | Cron expression or `@every {duration}` |
| `scheduler.disk_check.enabled` | Boolean | `true` | No | Run the disk check task |
| `scheduler.disk_check.schedule` | Cron expression or interval | `"@every 5m"` | No | Cron expression or `@every {duration}` |
| `scheduler.security_cleanup.enabled` | Boolean | `true` | No | Run the security cleanup task |
| `scheduler.security_cleanup.schedule` | Cron expression or interval | `"30 3 * * *"` | No | Cron expression or `@every {duration}` |
| `scheduler.cookie_key_rotation.enabled` | Boolean | `true` | No | Run the cluster-wide cookie signing key rotation task |
| `scheduler.cookie_key_rotation.schedule` | Cron expression or interval | `"20 3 * * *"` | No | Cron expression or `@every {duration}` |
| `scheduler.ip_block_cleanup.enabled` | Boolean | `true` | No | Run the ip block cleanup task |
| `scheduler.ip_block_cleanup.schedule` | Cron expression or interval | `"@every 1m"` | No | Cron expression or `@every {duration}` |
| `scheduler.health_probe.enabled` | Boolean | `true` | No | Run the health probe task |
| `scheduler.health_probe.schedule` | Cron expression or interval | `"@every 30s"` | No | Cron expression or `@every {duration}` |
| `scheduler.i2p_health.enabled` | Boolean | `true` | No | Run the i2p health task |
| `scheduler.i2p_health.schedule` | Cron expression or interval | `"@every 10m"` | No | Cron expression or `@every {duration}` |
| `scheduler.privacy_request_worker.enabled` | Boolean | `true` | No | Run the privacy request worker task |
| `scheduler.privacy_request_worker.schedule` | Cron expression or interval | `"@every 1m"` | No | Cron expression or `@every {duration}` |
| `scheduler.privacy_request_cleanup.enabled` | Boolean | `true` | No | Run the privacy request cleanup task |
| `scheduler.privacy_request_cleanup.schedule` | Cron expression or interval | `"45 3 * * *"` | No | Cron expression or `@every {duration}` |
| `scheduler.cluster_heartbeat.enabled` | Boolean | `true` | No | Run the cluster heartbeat task (cluster mode only) |
| `scheduler.cluster_heartbeat.schedule` | Cron expression or interval | `"@every 30s"` | No | Cron expression or `@every {duration}` |
| `scheduler.cluster_prune.enabled` | Boolean | `true` | No | Run the cluster prune task (cluster mode only) |
| `scheduler.cluster_prune.schedule` | Cron expression or interval | `"@every 1m"` | No | Cron expression or `@every {duration}` |
| `scheduler.saml_cert_rotation.enabled` | Boolean | `true` | No | Run the saml cert rotation task (only with a SAML provider) |
| `scheduler.saml_cert_rotation.schedule` | Cron expression or interval | `"30 3 * * *"` | No | Cron expression or `@every {duration}` |

#### `security.*`

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `security.allowlist` | List | `[]` | No | YAML-seeded IPs and CIDR ranges that bypass IP blocklists, rate limits, and country blocking; entries are read-only in the admin UI. Invalid entries, including IPv4 prefixes broader than `/8` and IPv6 prefixes broader than `/16`, are skipped with one warning per distinct invalid entry; normalized duplicates keep the first entry and produce one warning |
| `security.ip_block.enabled` | Boolean | `true` | No | Block abusive IPs |
| `security.ip_block.escalation` | Boolean | `true` | No | Lengthen the block of a repeat offender |
| `security.ip_block.first_duration` | Duration | `1h` | No | First block length |
| `security.ip_block.max_duration` | Duration | `7d` | No | Longest block |
| `security.mfa.enabled` | Boolean | `false` | No | Require two-factor authentication for administrators |
| `security.mfa.methods` | List of strings | `[totp, passkey]` | No | Allowed two-factor methods (`totp`, `passkey`) |

#### `seo.*`

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `seo.author` | String | `""` | No | Author/organization name |
| `seo.og_image` | URL | `""` | No | OpenGraph image URL for social sharing |
| `seo.twitter_handle` | String | `""` | No | Twitter @handle for cards |
| `seo.title_separator` | String | `" - "` | No | Separator between the title and the tagline in <title> |
| `seo.meta_tags` | Map | `{}` | No | Extra <meta name="..." content="..."> tags |
| `seo.canonical` | URL | `""` | No | Absolute https URL that replaces the request origin in canonical and og:url links |
| `seo.noindex` | Boolean | `false` | No | true = every page is marked noindex,nofollow (a private instance) |
| `seo.opengraph.enabled` | Boolean | `true` | No | false = no og:* tags |
| `seo.opengraph.type` | String | `website` | No | og:type |
| `seo.opengraph.site_name` | String | `""` | No | og:site_name |
| `seo.twitter.enabled` | Boolean | `true` | No | false = no twitter:* tags |
| `seo.twitter.card` | Enum | `summary_large_image` | No | summary or summary_large_image |
| `seo.twitter.creator` | String | `""` | No | @handle of the content creator |
| `seo.verification.google` | String | `""` | No | Google Search Console verification code |
| `seo.verification.bing` | String | `""` | No | Bing Webmaster Tools |
| `seo.verification.yandex` | String | `""` | No | Yandex Webmaster |
| `seo.verification.baidu` | String | `""` | No | Baidu Webmaster |
| `seo.verification.pinterest` | String | `""` | No | Pinterest verification |
| `seo.verification.facebook` | String | `""` | No | Facebook domain verification |
| `seo.verification.custom` | List | `[]` | No | Custom meta tags (see below) |
| `seo.sitemap.max_urls` | Integer | `50000` | No | Sitemap protocol limit |
| `seo.sitemap.include_images` | Boolean | `false` | No | Add <image:image> entries for each page's images (see "Sitemap images") |
| `seo.feed.max_items` | Integer | `50` | No | Entries per feed |
| `seo.feed.title` | String | `""` | No | Channel/feed title |

#### `server.*`

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.token` | Secret string | (generated) | No | Operator token (secret): generated at first run when empty, kept in `secrets.yml` |

#### `session.*`

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|

#### `ssl.*`

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `ssl.key` | File path | `""` | Yes | Manual private-key path (PEM); empty means the key is in the `ssl.cert` file; a key without `ssl.cert` is ignored with ONE warning; a pair that cannot be loaded is ONE warning and auto-detection applies ("Startup Never Fails") |
| `ssl.letsencrypt.dns_credentials` | Secret string | `{}` | No | ONE flat map of the provider's lego environment variable names to string values (secrets, kept in `secrets.yml`), for example `DNSUPDATE_TSIG_KEY: "acme"` |

#### `third_party.*`

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `third_party.maps.enabled` | Boolean | `false` | No | The project's source sets the default |
| `third_party.maps.provider` | Enum | `openstreetmap` | No | openstreetmap or custom |
| `third_party.maps.tile_url` | URL | `"https://tile.openstreetmap.org/{z}...` | No | Map tile URL template |
| `third_party.maps.attribution` | Map | `"© OpenStreetMap contributors"` | No | Map attribution text |
| `third_party.maps.proxy` | Boolean | `false` | No | `true`: the server fetches the tiles and no browser contacts the provider (required for Tor and I2P visitors) |
| `third_party.maps.geocoder_url` | URL | `"https://nominatim.openstreetmap.org"` | No | Geocoder URL |

#### `tor.*`

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `tor.enabled` | Boolean | `true` | No | Truthy or falsy: start the hidden service when the `tor` binary exists; false never starts Tor |

#### `update.*`

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|

#### `user.*`

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `user.preferences.use_tor_network` | Boolean (inherit when unset) | `null` | No | Per-user Tor outbound preference; unset inherits `tor.use_network` |
| `user.registration.email_verify_ttl` | Duration | `48h` | No | Verification link lifetime, 1h to 7d |
| `user.registration.allowed_domains` | List | `[]` | No | Email domain restrictions (applies to open mode) Empty = all domains allowed |
| `user.registration.blocked_domains` | List | `[]` | No | Block specific domains |
| `user.password_reset_ttl` | Duration | `1h` | No | Lifetime of a password reset link |
| `user.tokens.enabled` | Boolean | `true` | No | Allow users to generate API tokens |
| `user.tokens.max_per_user` | Integer | `5` | No | Maximum tokens per user |
| `user.tokens.expiration_days` | Integer | `0` | No | Token expiration (0 = never) |
| `user.auth.require_2fa` | Boolean | `false` | No | Require 2FA for all users |
| `user.auth.allow_2fa` | Boolean | `true` | No | Allow 2FA (user choice) |
| `user.roles.permissions_readonly` | List | `- read` | No | Permissions of a read-only role |
| `user.username_blocklist_extra` | List | `[]` | No | Extra reserved user names (list) |
| `user.auth.partial_session_ttl` | Duration | `5m` | No | Lifetime of the mid-login cookie before two-factor completes (1m-15m) |

#### `web.*`

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `web.hsts.enabled` | Boolean | `true` | No | Send the `Strict-Transport-Security` header |
| `web.hsts.max_age_seconds` | Integer seconds | `63072000` | No | HSTS lifetime in seconds (2 years, preload-list eligible) |
| `web.hsts.include_subdomains` | Boolean | `true` | No | Add `includeSubDomains` to the HSTS header |
| `web.hsts.preload` | Boolean | `true` | No | Add `preload` to the HSTS header |
| `web.headers.coop` | String | `"unsafe-none"` | No | Modern / privacy / cross-origin headers — see subsections below |
| `web.headers.coep` | String | `"unsafe-none"` | No | Cross-Origin-Embedder-Policy |
| `web.headers.corp` | String | `"cross-origin"` | No | Cross-Origin-Resource-Policy |
| `web.headers.origin_agent_cluster` | Boolean | `true` | No | Send the `Origin-Agent-Cluster` header |
| `web.headers.cross_domain_policies` | String | `"none"` | No | X-Permitted-Cross-Domain-Policies |
| `web.headers.dns_prefetch_control` | String | `""` | No | "" = omit (browser default) |
| `web.headers.sec_fetch_validation` | Boolean | `true` | No | Reject cross-site state-changing requests on frontend routes only (a CSRF defense layer) |
| `web.headers.server_timing_in_debug_only` | Boolean | `true` | No | never emit Server-Timing in production |
| `web.headers.clear_site_data_on_logout` | Boolean | `true` | No | Send `Clear-Site-Data` on logout |
| `web.headers.clear_site_data_on_account_delete` | Boolean | `true` | No | Send `Clear-Site-Data` on account deletion |
| `web.headers.clear_site_data_on_consent_withdrawal` | Boolean | `true` | No | Send `Clear-Site-Data` when consent is withdrawn |
| `web.headers.clear_site_data_execution_contexts` | Boolean | `false` | No | `true`: token-revocation responses also send `executionContexts`, which reloads open SPA tabs (Forget, which revokes nothing, never does) |
| `web.headers.nel_enabled` | Boolean | `true` | No | Send Network Error Logging headers |
| `web.headers.nel_max_age_seconds` | Integer seconds | `2592000` | No | NEL `max_age` in seconds (30 days) |
| `web.headers.nel_include_subdomains` | Boolean | `true` | No | NEL covers subdomains |
| `web.headers.nel_sample_rate` | Number | `1.0` | No | 0.0..1.0 — sample failures to control volume |
| `web.csp.enabled` | Boolean | `true` | No | Send the `Content-Security-Policy` header |
| `web.csp.mode` | Enum | `enforce` | No | enforce \| report-only |
| `web.csp.reports_enabled` | Boolean | `true` | No | Accept and store CSP violation reports |
| `web.robots.allow` | List | `- / - /api` | No | `robots.txt` Allow lines |
| `web.robots.deny` | List | `- /server/{admin_path}` | No | `robots.txt` Disallow lines |

Each `clear_site_data_on_*` switch controls only its matching response class.
Setting one to `false` omits the header without undoing session revocation,
cookie expiration, or audit recording. The `executionContexts` directive is
opt-in and is never sent by default.
| `web.security.report_url` | URL | `"https://github.com/{project_org}/{...` | No | Primary contact — GitHub private vulnerability reporting |
| `web.security.expires` | String | `"{1year}"` | No | Auto-calculated 1 year from generation |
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
| `--maintenance CMD` | — | Offline maintenance: `backup [file] [--include-ssl] [--include-data]`, `restore <file>`, `update [cmd]`, `mode <mode>`, `setup` |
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
supplies `restore`:

```yaml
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
`maintenance.cleanup`; a new/default value goes in `server.yml`:

```yaml
maintenance:
  cleanup:
    disk_threshold: 90
    log_retention_days: 7
```

Offline `--maintenance backup` includes the referenced database, cache, and
syslog TLS files plus an external `ssl.cert` or `ssl.key`. Use `--include-ssl`
to include the full `{config_dir}/ssl/` directory or `--include-data` to include
all of `{data_dir}/`; required databases and `{data_dir}/assets/` are included
without that flag. Restores put referenced connection TLS files back under
`{config_dir}/ssl/`, preserve syslog filenames, and set private TLS keys to
`0600`.

Backups are skipped when disk usage exceeds `disk_threshold`; the default is
90 percent. The same setting applies to scheduled, admin-panel, API, and
offline maintenance backups. Values outside 1–100 are reset to 90 with a
warning. Rotated non-audit log archives older than `log_retention_days` are
removed by the daily log-rotation task; the default is 7 days. Audit archives
remain governed by their separate hash-chain retention policy. Values below
1 are reset to 7 days with a warning.

## Update Policy

Update settings are stored under `update` in the file that currently
supplies each value. A new/default value goes in `server.yml`; the server
never creates a hand-written drop-in. The release channel is `stable`, `beta`,
or `devel`; `daily`, `rolling`, `dev`, and `development` are accepted aliases
and are normalized to `devel`. Channels are cumulative: beta includes stable
releases, and devel includes beta and stable releases.

```yaml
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

Set the admin contact address with `contact.admin.email` and the admin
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
headers from untrusted peers are ignored. Configure trusted proxy addresses under
`proxy.trusted` before relying on forwarded headers.

### Database

```yaml
db:
  # sqlite | libsql | postgres | mysql | mssql
  driver: sqlite
  # For network databases:
  url: ""
  host: ""
  name: caslink
  username: caslink
  sslmode: ""
  # Always-on SQLite mirror when the primary database is remote.
```

Every `db.*` setting requires a restart. Credential fields (`db.password` and
`db.token`) are stored in `secrets.yml`; the other fields may be stored in
`server.yml` or a drop-in.

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `db.driver` | Enum | `sqlite` | Yes | Select SQLite, libSQL, PostgreSQL, MySQL, or SQL Server. |
| `db.url` | Connection URL | Empty | Yes | Configure the complete database connection; credentials in the URL are moved to `secrets.yml`. |
| `db.host` | Host, IP, socket, or SQLite path | `localhost` | Yes | Set the database host or supported Unix socket; SQLite also accepts an absolute file path. |
| `db.port` | Integer | Empty (driver default) | Yes | Set the database listener port. |
| `db.name` | String | `caslink` | Yes | Select the database name. |
| `db.username` | String | `caslink` | Yes | Set the database user name. |
| `db.password` | Secret string | Empty | Yes | Set the database password in `secrets.yml`. |
| `db.token` | Secret string | Empty | Yes | Set the libSQL authentication token in `secrets.yml`. |
| `db.sslmode` | TLS mode | Empty (driver default) | Yes | Select database TLS and certificate verification behavior. |
| `db.ssl_ca` | File name | Empty | Yes | Select a private CA file under `{config_dir}/ssl/`. |
| `db.ssl_cert` | File name | Empty | Yes | Select the client certificate under `{config_dir}/ssl/`. |
| `db.ssl_key` | File name | Empty | Yes | Select the client private key under `{config_dir}/ssl/`. |
| `db.cache.path` | File path | `{data_dir}/db/cache.db` | Yes | Set the local SQLite mirror file used with a remote primary. |
| `db.cache.sync_interval` | Duration | `30s` | Yes | Set how often background synchronization refreshes the mirror. |
| `db.cache.max_age` | Duration | `1h` | Yes | Read from the remote while it is reachable when a mirror table is older than this age. |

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

#### Cluster and Mixed Mode

A local SQLite primary is a single instance. A remote primary shared by several
nodes is a cluster; adding `db.replicas` creates Mixed Mode, where each node
can maintain its own downstream copies. The shared remote primary remains the
only source of truth. Application writes never go to replicas, and the server
never promotes a replica or fails over to it. Database failover and promotion
belong to the database infrastructure.

Mixed Mode requires a shared Valkey/Redis service. Committed row changes are
published through durable Valkey Streams and applied to each node's replicas
in commit order. Every replica must use a schema compatible with the primary,
and all cluster nodes must run the same application version. A replica with
`sync: false` is a manual copy and does not receive or acknowledge stream
events. When the primary is unavailable, the local SQLite mirror handles
degraded reads and writes while the server retries the primary; a replica is
never used as a substitute.

For All-in-One Valkey, enable persistent AOF and use
`maxmemory-policy volatile-lru`: application cache entries need TTLs, while
replication stream entries do not. Stream trimming follows acknowledged
consumer progress. Pub/sub may wake a publisher or replica sooner, but stream
polling and acknowledged sequence positions preserve delivery if notifications
are lost. Configure each node's replica list under `db.replicas` and its
`db.sync` policy; see the configuration key reference below.

### Cache

Cache settings reload without a server restart. Credentials are stored in
`secrets.yml`; TLS file names resolve inside `{config_dir}/ssl/`.

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `cache.type` | Enum | `memory` | No | Select `none`, `memory`, `valkey`, or `redis`. |
| `cache.url` | Connection URL | Empty | No | Configure the complete cache connection; URL credentials are moved to `secrets.yml`. |
| `cache.host` | Host or Unix socket | `localhost` | No | Set the cache host or socket path when no URL is used. |
| `cache.port` | Integer | `6379` | No | Set the cache listener port. |
| `cache.username` | String | Empty | No | Set the optional cache ACL user name. |
| `cache.password` | Secret string | Empty | No | Set the cache password in `secrets.yml`. |
| `cache.db` | Integer | `0` | No | Select the Redis-compatible logical database. |
| `cache.tls` | Boolean | `false` | No | Enable TLS for the cache connection. |
| `cache.tls_skip_verify` | Boolean | `true` | No | Skip certificate verification when TLS is enabled and no custom CA is configured. |
| `cache.tls_ca` | File name | Empty | No | Select a private CA file under `{config_dir}/ssl/`; configuring it enables certificate verification against that CA. |
| `cache.tls_cert` | File name | Empty | No | Select the client certificate under `{config_dir}/ssl/`. |
| `cache.tls_key` | File name | Empty | No | Select the client private key under `{config_dir}/ssl/`. |
| `cache.pool_size` | Integer | `10` | No | Set the maximum cache connection pool size. |
| `cache.min_idle` | Integer | `2` | No | Set the minimum idle cache connections. |
| `cache.timeout` | Duration | `5s` | No | Set the cache operation timeout. |
| `cache.prefix` | String | `caslink:` | No | Prefix application cache keys. |
| `cache.ttl` | Duration | `1h` | No | Set the default cache entry lifetime. |
| `cache.cluster` | Boolean | `false` | No | Enable Valkey/Redis Cluster mode. |
| `cache.cluster_nodes` | String list | Empty | No | List the nodes used by Valkey/Redis Cluster. |

### Rate Limiting

```yaml
limit:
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

Login is limited to five attempts per 15 minutes per source IP and login
identifier. Password and username recovery are limited to three requests per
hour per IP; registration is limited to five requests per hour per IP. These
endpoint limits are fixed and do not have separate configuration keys. The
legacy `server.rate_limit`, `server.limits`, `rate_limit`, and `limits`
sections migrate in place to `limit`; conflicting legacy aliases remain in
the source and backup, are ignored for that start, and report degraded
configuration health.

### Session

```yaml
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
```

### Scheduler

All tasks run via the built-in cron scheduler. Override schedules or disable
skippable tasks under the root `scheduler` mapping:

```yaml
scheduler:
  timezone: America/New_York
  catch_up_window: 1h
  geoip_update:
    schedule: "17 4 * * 0" # Example operator override; the first-run default is randomized.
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

Disk alerts inspect the filesystems that contain the data, log, and backup
directories. Each filesystem is reported once per server node.

```yaml
notify:
  disk_low:
    enabled: true
    threshold_percent: 85
    repeat: 24h
```

The built-in `scheduler.disk_check` task runs every five minutes by default.
An alert repeats after the configured interval while usage stays above the
threshold. Recovery clears the alert after usage falls five percentage points
below the threshold.

```yaml
notify:
  email:
  # Defaults to the app title and no-reply@{fqdn}.
  from_name: ""
  from_email: ""
  events_startup: false
  events_shutdown: false
  events_backup_complete: false
  events_backup_failed: true
  events_ssl_expiring: true
  events_ssl_renewed: false
  events_ssl_renewal_failed: true
  events_login_alert: true
  events_security_alert: true
  events_scheduler_error: true
  events_password_changed: true
  events_token_regenerated: true
  events_update_available: false
  events_update_installed: true
  events_update_failed: true
  events_update_staged: true
  # The SMTP password belongs in secrets.yml as notify.email.smtp_password.
  smtp_host: ""
  smtp_port: 587
  smtp_username: ""
  # auto | starttls | tls | none
  smtp_tls: auto
```

The SMTP password is stored in `secrets.yml` under `notify.email.smtp_password`. Email availability is determined by the startup/reload SMTP connection check. Email is disabled when SMTP is unavailable or the public FQDN cannot be resolved.

The admin notification settings page controls these server-wide email defaults and the notification-center retention period. Per-account email preferences override a server default only for events that expose an email preference; email delivery requires working SMTP.

### GeoIP

```yaml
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
security:
  ip_block:
    history_retention_days: 90
```

### Compliance

```yaml
compliance:
  gdpr: false
  ccpa: false
  hipaa: false
  soc2: false
  pci_dss: false
  iso27001: false
  fedramp: false
  lgpd: false
  pipeda: false
  appi: false
  pdpa: false
```

All compliance standards are disabled by default; enabling compliance applies
the strictest-wins baseline described in the security rules.

### Metrics (Prometheus)

```yaml
metrics:
  enabled: true
  root:
    enabled: true
  include_system: true
  include_runtime: true
  allow_unauthenticated: false
  duration_buckets: [0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10]
  size_buckets: [100, 1000, 10000, 100000, 1000000, 10000000]
  loki:
    enabled: false
    url: ""
    tenant: ""
    environment: ""
    debug: false
```

The Prometheus and Grafana tokens (`metrics.prometheus.token` and `metrics.grafana.token`) and the Loki delivery-status token (`metrics.loki.token.pull`) are generated into `secrets.yml` with owner-only permissions when missing. The remote Loki push token or Basic credentials are set by the operator in `secrets.yml`. The push URL must end in `/loki/api/v1/push`; HTTP is allowed only for loopback or private-network destinations. The root `/metrics` aliases are enabled by default. Set `metrics.allow_unauthenticated` only on a network firewalled from untrusted clients. Metrics endpoints remain internal-only; restrict them at the reverse proxy or firewall level.

### Tor

The hidden service starts automatically when a Tor executable is available;
there is no enable/disable switch. A blank `binary` is auto-detected from
`PATH`. `expose` controls whether the known onion address is published through
public discovery, the shared footer, and an Onion-Location meta on eligible
clearnet HTML pages, not whether Tor starts. The meta is omitted from onion/I2P
and error responses. The service uses
an app-owned Tor process and dedicated configuration/data directories.

```yaml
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
user:
  registration:
  mode: open
  require_email_verification: true
  invite_expiration: 7d
  roles:
  available: [admin, moderator, user]
  default: user
org:
  creation:
  mode: open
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
  # Comma-separated origins; * continues origin resolution by default, blank disables CORS.
  cors: "*"
  headers:
    # Honor Sec-GPC: 1 as a privacy opt-out.
    honor_sec_gpc: true
    # Honor DNT: 1 as a privacy opt-out.
    honor_dnt: false
    clear_site_data_on_logout: true
    clear_site_data_on_account_delete: true
    clear_site_data_on_consent_withdrawal: true
    # Opt in to reloading open tabs on token-revocation responses.
    clear_site_data_execution_contexts: false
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
compression:
  enabled: true
  # gzip level 1–9.
  level: 5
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
proxy:
  # Extra public proxy IPs or CIDRs to trust for X-Forwarded-* headers.
  # Private and link-local ranges are always trusted.
  trusted: []
  # auto or one HTTP header name of 1–64 token characters.
  ip_header: auto
```

Client IP chains are walked from the nearest proxy toward the client. For
production, pin `ip_header` to the header your front proxy overwrites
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

## Remote syslog

Remote syslog delivery is separate from selecting `log.security.type: syslog`:
the format choice controls local `security.log`, while `log.syslog.enabled`
forwards access, server, error, audit, and security records through the
configured transport. Delivery uses a bounded asynchronous queue; when it
fills, the newest record is dropped and counted by
`caslink_log_remote_dropped_events_total`. Debug records are forwarded only
when `log.syslog.forward_debug` is enabled. Transient failures retry with
bounded exponential backoff, and credentials plus configured secrets are
redacted before records enter the queue.

UDP and TCP use port 514 by default; TLS uses port 6514. TCP and TLS use
octet-counted framing. TLS requires TLS 1.2 or newer and verifies the peer by
default. Optional CA, client certificate, and client key files are resolved
inside `{config_dir}/ssl/`; the client key must have mode `0600`. In cluster
deployments, provision referenced files separately on every node. UDP and
plain TCP provide no confidentiality or peer authentication.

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

The server can publish the HTTP application through an I2P eepsite. `i2p.enabled` defaults on in application containers and off on hosts. System containers running systemd or OpenRC count as hosts, so I2P stays off there unless explicitly enabled. An explicit YAML value overrides that computed default. `I2P_ENABLED` seeds the setting on first run only; after that, edit the configuration or use the `--i2p` command-line flag, which takes precedence on every start. `--i2p=false` explicitly disables the feature.

```yaml
i2p:
  enabled: false
  expose: false
  binary: ""
  sam_address: ""
```

The server starts the dedicated loopback backend only after the regular HTTP listener is serving. It prefers an available `i2pd` binary and otherwise connects to the configured external SAM bridge. Destination keys are persisted under the configured data directory. `expose` controls whether the eepsite address appears in public autodiscovery and health responses. Health endpoints are public and report normalized status; the hostname is included only when `expose` is true. The admin page reports operational details.
