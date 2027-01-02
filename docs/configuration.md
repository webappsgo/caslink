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
- `server.base_path`: serve from the domain root; an empty `server.operator_token` is
  generated on first run.
- `db.driver`: keep the SQLite default; `db.url`: use SQLite at
  `{db_dir}/server.db`; `db.port`: use the selected driver's default port.
- `logging.level`: follow the run mode. Empty `logging.access_log.pattern`
  falls back to Apache formatting. Empty `logging.syslog.address` disables
  syslog delivery.
- `metric.loki.url`: disable Loki delivery.
- `ssl.key`: use the key in `ssl.cert`; `ssl.letsencrypt.email`: use
  `contact.admin.email`; `ssl.letsencrypt.domains: []`: use the resolved
  hostnames.
- `web.cors`: send no CORS headers; `web.security.keyservers: []`: publish to
  no keyservers;
  `web.security.policy`: use the built-in safe-harbor text;
  `branding.accent`: use the built-in accent; and
  `announcements.messages: []`: display no banners.
- `security.encryption_key`: generate a key on first run;
  `user.registration.allowed_email_domains: []`: allow all email domains.
- `notify.email.from.name` and `notify.email.from.address`: use the application
  title and `no-reply@{fqdn}`, respectively; an empty
  `notify.email.smtp.host` leaves local SMTP autodetection enabled.
- `contact.admin.email`: behave as unset; `contact.general.email`: publish no
  general contact address (delivery to the general recipient still uses
  `contact.admin.email`).
- `update.min_version.cli` and `update.min_version.agent`: enforce no minimum;
  `tor.contact_email`: show no contact address; `tor.binary` and `i2p.binary`:
  detect the executable; and `branding.content.{name}.body`: show only the
  built-in page content.

For invalid values, the setting's default type, range, or validation applies:
the value is ignored with one warning naming the file, line, and key, and the
next lower layer applies. A malformed file is skipped at startup; while
running, its last good copy remains active. Invalid values normally do not
stop startup. A rejected database URL instead starts the server in maintenance
mode without substituting another database.

An invalid non-empty `server.operator_token` is preserved and disables operator-token
authentication; health reports `server_token_invalid` and startup logs the key
name without the token value. Remove only `server.operator_token` from `secrets.yml` and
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
starts. A connection URL takes precedence over all corresponding separate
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

## Configuration reset

The server records the current specification title timestamp `202701010244`
as `server.spec_version` in `server.yml` and in `server_state` (or
`srv_server_state` in a remote database). The template reset cutoff is
`202612311211`; this project's `reset_cutoff` is `202701010841`, so the
effective cutoff is `202701010841`. `SPEC.md` enables automatic reset with
`app_reset: true`. A server start resets only an existing store whose recorded
version is missing or older than the effective cutoff. A current installation
is not reset again on restart. If a stale local or remote database cannot be
reached, the reset deletes nothing and startup enters maintenance mode.

For a stale installation, Caslink drops its application tables on the primary
and each configured database-cluster member, then clears the contents of the
app-owned configuration, data, database, cache, log, and backup directories.
It keeps the database connection settings, `{config_dir}/instance.lock`,
`{config_dir}/ssl/`, the `tor/` and `i2p/` directories in config and data, and
`audit.log`, its `.anchor`, and `{log_dir}/audit/`. App-path symlinks remain in
place and are handled at their resolved paths. Symlinks found inside an app
tree are removed without following them. Configured data, cache, log, database,
or backup paths outside the app-owned tree are left untouched and named in a
warning. There is no reset backup to restore; operators must run setup and
reconfigure the installation. Configuration keys and file layouts have no
version-to-version upgrade path.

The required CLI records `app.spec_version` in `cli.yml` and applies its own
reset before any command that does work. A stale client reset removes its
profiles, saved tokens, response cache, and CLI logs, and returns to default
settings with no saved server connection. `--help`, `--version`, and shell
completions skip the reset and do not create client state. This reset has no
backup; configure the client again.

At every version, credentials written in `server.yml` or a regular drop-in
move to `secrets.yml` after an exact `.bak` copy of the source. A symlinked
drop-in stays read-only and its credentials remain there. Credentials in a
database or cache URL move with that URL when it contains a password or token.
## Reference

The sections below describe configuration keys, environment variables, and
the files that own them. Changes take effect immediately where supported;
database connection settings and other restart-required settings need a
service restart.
Empty values have meaning only where specified: an empty TLS domains list
uses the resolved hostnames; empty branding image URLs use embedded defaults;
empty general contact addresses fall back to the administrator address; and
empty minimum-version settings disable the minimum-version check. Empty values
for all other keys fall through to the next lower configuration layer.

### Configuration key reference

The catalog below follows the current AI.md PART 5 key reference. Only listed keys are configuration keys; recorded state and project-defined constants are not operator settings. Secrets are stored in `secrets.yml` as marked.

#### `server.*`: Server identity

| Key | Default | Description |
|-----|---------|-------------|
| `server.port` | `{random}` | Port the server listens on: one port, or `{http},{https}`; empty picks a free 64xxx port once and saves it; `0:{https}` or `none:{https}` serves HTTPS only |
| `server.address` | `"[::]"` | IP address the server listens on; quote it, a bare `[::]` is a YAML list |
| `server.mode` | `production` | `production`, `development` or `debug`; sets log detail and debugging behavior (PART 6) |
| `server.admin_path` | `administration` | URL segment of the admin panel under `/server/` |
| `server.api_version` | `v1` | Version segment of `/api/{api_version}/` routes; clients use the same |
| `server.base_path` | `/` | Path the application is served under behind a proxy; empty or `/` is the root. `/robots.txt` and `/.well-known/**` are also answered at the origin root |
| `server.public_origin` | `""` | Fixed `https://host` used in e-mailed links; empty uses the first `DOMAIN` host |
| `server.operator_token` | (generated) | Secret that grants full admin access; generated at first run when empty, kept in `secrets.yml` |
| `server.pid_file` | `true` | Write a PID file at start; ignored in containers and on Windows |
| `server.daemonize` | `false` | Detach from the terminal when started by hand |

#### `data.*`, `cache.*`, `backup.dir`, `logging.dir`: Directories and data sources

| Key | Default | Description |
|-----|---------|-------------|
| `data.dir` | `{data_dir}` | Where application data is stored (`--data`, then `DATA_DIR`, then this key) |
| `cache.dir` | `{cache_dir}` | Where disposable files are cached on disk (`--cache`, then `CACHE_DIR`, then this key) |
| `data.nvd.url` | `"https://nvd.nist.gov/feeds/json/cve/2.0"` | Where the CVE database is downloaded from (a mirror for offline sites) |
| `data.trivy.enabled` | `false` | Also download the Trivy vulnerability database |
| `data.trivy.url` | `"ghcr.io/aquasecurity/trivy-db:2"` | Where the Trivy database is pulled from (OCI layer, schema version 2) |

The configuration directory has no key: `--config`, then `CONFIG_DIR`, then the platform default locate the file itself.

#### `db.*`: Database

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `db.driver` | `sqlite` | | Database type: `sqlite`, `libsql`, `postgres`, `mysql` (`mariadb`) or `mssql`; empty keeps SQLite |
| `db.url` | `""` | | Full connection string; when set it wins over the separate fields; empty uses SQLite at `{db_dir}/server.db`; `${DATABASE_URL}` ties it to the environment |
| `db.host` | `localhost` | | Database server host |
| `db.port` | `""` | | Database server port; empty uses the driver default (PostgreSQL `5432`, MySQL and MariaDB `3306`, SQL Server `1433`) |
| `db.name` | `{project_name}` | | Database name |
| `db.user` | `{project_name}` | | Database user |
| `db.password` | `""` | | Database password (secret); `${DB_PASSWORD}` ties it to the environment |
| `db.token` | `""` | | libSQL auth token (secret) |
| `db.tls.mode` | `""` | | `disable`, `prefer`, `require`, `verify-ca` or `verify-full`; empty follows the connection string ("TLS") |
| `db.tls.ca` | `""` | | CA file to trust for the database server (not used by `libsql`) |
| `db.tls.cert` | `""` | | Client certificate file for mutual TLS (not used by `libsql`) |
| `db.tls.key` | `""` | | Key file of that client certificate (not used by `libsql`) |
| `db.pool.max_open` | `25` | | Most connections open at once |
| `db.pool.max_idle` | `5` | | Most connections kept open while idle |
| `db.pool.max_lifetime` | `5m` | minutes | A connection older than this is replaced |
| `db.pool.max_idle_time` | `1m` | minutes | A connection idle longer than this is closed |
| `db.cluster.{type}.{key}` | unset | | A database that receives a copy of the primary and can take over (PART 34 "Database Clustering") |
| `db.cluster.{num}.{type}.{key}` | unset | | The same, numbered; required for two members of one type |

#### `db.cache.*`: Cache server (Valkey/Redis)

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `db.cache.type` | `memory` | | `memory`, `valkey`, `redis` or `none`; cluster mode needs `valkey` or `redis` |
| `db.cache.url` | `""` | | Full connection string; when set it wins over the separate fields |
| `db.cache.host` | `localhost` | | Cache server host |
| `db.cache.port` | `6379` | | Cache server port |
| `db.cache.user` | `""` | | Cache ACL user |
| `db.cache.password` | `""` | | Cache password (secret) |
| `db.cache.db` | `0` | | Numbered database on the cache server |
| `db.cache.tls.mode` | `""` | | `off`, `require`, `verify-ca` or `verify-full`; empty follows the URL scheme (`rediss://`, `valkeys://` mean TLS) |
| `db.cache.tls.ca` | `""` | | CA file to trust for the cache server |
| `db.cache.tls.cert` | `""` | | Client certificate file for the cache |
| `db.cache.tls.key` | `""` | | Key file of that client certificate |
| `db.cache.pool_size` | `10` | | Most connections to the cache server |
| `db.cache.timeout` | `5s` | seconds | A cache operation is given up after this long |
| `db.cache.key_prefix` | `"{project_name}:"` | | Text put before every key, so applications can share one cache server |
| `db.cache.cluster_nodes` | `[]` | | Node list of a Valkey or Redis Cluster; listing any turns cluster mode of the client on |

#### `logging.*`: Log files and syslog

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `logging.dir` | `{log_dir}` | | Folder of the live log files (`--log`, then `LOG_DIR`, then this key) |
| `logging.level` | `""` | | `debug`, `info`, `warn` or `error`; empty follows `server.mode`; `debug` log output needs the debug flag or mode |
| `logging.rotate` | `weekly,50MB` | megabytes | When live logs roll over: `never`, `daily`, `weekly`, `monthly`, `yearly`, a size, or a time and a size joined by a comma ("Rotation Options") |
| `logging.retention` | `0` | files | Rotated files kept: a bare number is a count (`1` keeps one, `0` keeps none), a value with a unit (`30d`, `4w`, `6mo`) keeps by age, `forever` never deletes ("Retention Options") |
| `logging.compress` | `true` | | Gzip rotated files; live files are never compressed |
| `logging.access_log.file` | `access.log` | | Access log file name or path; a relative value is inside `logging.dir` |
| `logging.access_log.format` | `apache` | | `apache` (Combined), `apache_common`, `nginx`, `json` or `custom` |
| `logging.access_log.pattern` | `""` | | Line pattern used when the format is `custom`; empty falls back to `apache` with ONE warning |
| `logging.access_log.rotate` | `monthly` | megabytes | Rotation rule of the access log only |
| `logging.server_log.file` | `server.log` | | Server log file name or path |
| `logging.error_log.file` | `error.log` | | Error log file name or path |
| `logging.debug_log.file` | `debug.log` | | Debug log file name or path; written only in debug mode |
| `logging.security_log.file` | `security.log` | | Security log file name or path |
| `logging.security_log.format` | `fail2ban` | | `fail2ban`, `syslog`, `cef`, `json` or `text`; the generated Fail2ban rules need `fail2ban` |
| `logging.audit_log.file` | `audit.log` | | Audit log file name inside `logging.dir`: 1–64 characters of `[A-Za-z0-9._-]`, not ending in `.anchor` and not the name of another log |
| `logging.audit_log.format` | `ocsf` | | `ocsf` (OCSF events, one JSON object per line) or `cef` (for older tools) ("Audit Log Format") |
| `logging.audit_log.rotate` | `daily` | megabytes | Rotation rule of the audit log only |
| `logging.audit_log.retention` | `0` | files | As `logging.retention`, for rotated audit files; a compliance limit sets a minimum age ("Compliance Limits") |
| `logging.audit_log.group` | `""` | | System installs: an existing OS group that may read the audit log |
| `logging.audit_log.mask_usernames` | `false` | | Hide user names in logs; e-mail addresses are always hidden |
| `logging.audit_log.include_user_agent` | `true` | | Record the client's user agent with each audit entry that comes from a request |
| `logging.syslog.address` | `""` | | Syslog server `host`, `host:port` (`[::1]:514`) or an absolute Unix socket path; setting it turns syslog on |
| `logging.syslog.transport` | `udp` | | `udp`, `tcp` or `tls`; a missing port takes UDP and TCP 514, TLS 6514 |
| `logging.syslog.facility` | `user` | | Syslog facility |
| `logging.syslog.debug` | `false` | | Also send debug lines to syslog, only while debug mode produces them |
| `logging.syslog.tls.verify` | `true` | | Check the syslog server certificate |
| `logging.syslog.tls.ca` | `""` | | CA file to trust for the syslog server |
| `logging.syslog.tls.cert` | `""` | | Client certificate file for syslog |
| `logging.syslog.tls.key` | `""` | | Key file of that certificate |

Audit logging is required and has no switch. **Where rotated files go:** every rotated log moves to `{log_dir}/old/`, and every rotated audit log to `{log_dir}/audit/`; the live files stay in `{log_dir}`, a log with its own path included. The server creates both folders when missing.

#### `terminal.*`: Terminal output

| Key | Default | Description |
|-----|---------|-------------|
| `terminal.color` | `auto` | Color in the server's console output: `auto`, or a truthy or falsey value (`--color`, `{PROJECT_NAME}_OUTPUT_COLOR`); a non-empty `NO_COLOR` wins |
| `terminal.emoji` | unset | Emoji in console output; unset is automatic (`{PROJECT_NAME}_OUTPUT_EMOJI`); a non-empty `NO_COLOR` wins |

#### `metric.*`: Metrics and network log sinks

| Key | Default | Description |
|-----|---------|-------------|
| `metric.enabled` | `true` | Serve the `/server/metrics` endpoint |
| `metric.root_alias` | `true` | Also serve it at `/metrics` |
| `metric.allow_unauthenticated` | `false` | Serve metrics without a token; firewalled networks only |
| `metric.prometheus.token` | `""` | Token Prometheus must send to scrape; generated into `secrets.yml` when unset |
| `metric.grafana.token` | `""` | Token Grafana must send to scrape; generated into `secrets.yml` when unset |
| `metric.loki.url` | `""` | Loki push URL, which MUST end in `/loki/api/v1/push` ("Loki sink"); setting it turns Loki forwarding on |
| `metric.loki.user` | `""` | User name for Loki Basic authentication |
| `metric.loki.password` | `""` | Password for Loki Basic authentication (secret) |
| `metric.loki.push_token` | `""` | Bearer token sent to Loki (secret); when set it is used instead of user and password |
| `metric.loki.status_token` | `""` | Token a caller needs to read the Loki delivery status; generated into `secrets.yml` when unset |
| `metric.loki.tenant` | `""` | Loki tenant ID (`X-Scope-OrgID`) |
| `metric.loki.environment` | `""` | Value of the `environment` label on every line |
| `metric.loki.debug` | `false` | Also send debug lines to Loki, only while debug mode produces them |

#### `ssl.*`: TLS

| Key | Default | Description |
|-----|---------|-------------|
| `ssl.enabled` | `auto` | Serve HTTPS: `auto` turns it on when a valid certificate matching `{fqdn}` is found ("Certificate Lookup Order") or Let's Encrypt is on; `true` forces it, `false` keeps plain HTTP (set `false` behind a reverse proxy that speaks HTTP to this server) |
| `ssl.cert` | `""` | Your certificate file (PEM, full chain), used instead of the automatic search; user managed, never renewed by the server |
| `ssl.key` | `""` | Key file of that certificate; empty means the key is in the `ssl.cert` file |
| `ssl.min_version` | `"TLS1.2"` | Oldest TLS version accepted: `TLS1.2` or `TLS1.3` |
| `ssl.letsencrypt.enabled` | `false` | Get and renew a certificate from Let's Encrypt |
| `ssl.letsencrypt.email` | `""` | Contact address given to Let's Encrypt; empty uses `contact.admin.email` |
| `ssl.letsencrypt.challenge` | `http-01` | How ownership is proven: `http-01`, `tls-alpn-01` or `dns-01` |
| `ssl.letsencrypt.domains` | `[]` | Extra names for the certificate, added to the `DOMAIN` hosts without duplicates |
| `ssl.letsencrypt.staging` | `false` | Use the Let's Encrypt test server; its certificates are not trusted |
| `ssl.letsencrypt.dns.provider` | `""` | DNS service used for `dns-01` |
| `ssl.letsencrypt.dns.credentials` | `{}` | That service's lego environment variables and values (secrets), for example `DNSUPDATE_TSIG_KEY: "acme"` |

#### `limit.*`: Limits

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `limit.rate.read.requests` | `120` | | Page and API reads one client may make per minute |
| `limit.rate.write.requests` | `10` | | Changes one client may make per minute |
| `limit.rate.health.requests` | `120` | | Health checks one client may make per minute |
| `limit.rate.token_ops.requests` | `10` | | Token create, reveal, rotate and revoke attempts per 15 minutes |
| `limit.rate.auth_failures.per_ip` | `5` | | Failed logins from one IP before it is locked for 15 minutes |
| `limit.rate.upload.requests` | `10` | | Uploads one client may make per hour |
| `limit.rate.per_client_max` | `240` | | Most requests of all kinds one client may make per minute |
| `limit.max_body_size` | `10MB` | megabytes | Largest body of an ordinary request; uploads have their own limit |
| `limit.max_active_requests` | unset | | Requests handled at once before answering `503`; unset is `max(32, min(4096, logical CPUs × 64))` |
| `limit.timeout.read` | `30s` | seconds | Longest time to receive an ordinary request |
| `limit.timeout.write` | `30s` | seconds | Longest time to send an ordinary response |

A request "client" is the token when the request carries a valid one, otherwise the IP address.

#### `compression.*`, `web.*`: Web

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `compression.level` | `5` | | Compression effort 1-9 (gzip, brotli); `0` turns compression off |
| `web.cors` | `"*"` | | Which other sites may call this server: `*` (every origin, no credentials), `fqdn`, `remote`, a list of origins or a mix; empty means none ("CORS") |
| `web.hsts.max_age` | `2y` | seconds | How long browsers must use HTTPS only; `0` turns HSTS off; under one year the site cannot be preloaded |
| `web.hsts.include_subdomains` | `true` | | Apply that rule to subdomains too |
| `web.hsts.preload` | `true` | | Ask browsers to ship the domain as HTTPS-only; hard to undo, and needs `include_subdomains` and at least one year |
| `web.csp.mode` | `enforce` | | Content Security Policy: `enforce`, `report-only` or `off` |
| `web.headers.honor_gpc` | `true` | | Treat a `Sec-GPC: 1` request as an opt-out of sale and sharing |
| `web.headers.honor_dnt` | `false` | | Treat `DNT: 1` like that signal, except for the sale opt-out |
| `web.robots.allow` | `["/", "/api"]` | | Paths search engines may crawl |
| `web.robots.deny` | `[]` | | Paths they may not; these also leave the sitemap |
| `web.security_txt.report_url` | `"https://github.com/{project_org}/{project_name}/security/advisories/new"` | | First place to report a vulnerability |
| `web.security_txt.policy` | `""` | | Your disclosure policy page (Markdown, at most 65,536 bytes); empty uses the built-in safe-harbor text ("Disclosure policy storage") |
| `web.security_txt.keyservers` | `["keys.openpgp.org"]` | | Where the security PGP key is published; `[]` publishes nowhere |

The `Expires` line of `security.txt` is calculated at generation, one year ahead; it has no key.

#### `branding.*`, `announcements.*`: Branding

| Key | Default | Description |
|-----|---------|-------------|
| `branding.title` | `{app_name}` | Name shown everywhere (brand, page titles, About, e-mail); default is the IDEA.md project variable `app_name`, or `project_name` without one |
| `branding.tagline` | `""` | Short slogan: one string, or a map of language tag to string |
| `branding.description` | `""` | Longer text used in page metadata (meta, OpenGraph, manifest, `llms.txt`, health); it never replaces the About content, which comes from IDEA.md |
| `branding.favicon` | `""` | Browser tab icon: an `https://` URL, a `data:` URI or a file name in `{data_dir}/assets/` |
| `branding.logo` | `""` | Logo, in the same three forms |
| `branding.theme` | `dark` | Theme for visitors without a theme cookie: `dark`, `light` or `auto` |
| `branding.accent` | `""` | Brand color `#RRGGBB`; empty uses the built-in one |
| `branding.content.{name}.format` | `md` | `md`, `html` or `txt` for your text; `header` and `footer` are `html` only; `{name}` is `header`, `about`, `privacy`, `terms` or `footer` ("Page Content") |
| `branding.content.{name}.body` | (empty) | Your text: one string, or a map from language code to string with an optional `default`; empty leaves the built-in content |
| `announcements.messages` | `[]` | Banners shown to visitors; none listed means no banner |

#### `session.*`: Sessions

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `session.admin.expiry` | `30d` | days | Admins sign in again after this long |
| `session.admin.idle_timeout` | `24h` | minutes | Admins are signed out after this much inactivity |
| `session.user.expiry` | `7d` | days | Users sign in again after this long |
| `session.user.idle_timeout` | `24h` | minutes | Users are signed out after this much inactivity |

#### `security.*`, `mfa.*`: Security

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `security.blocklists.enabled` | `true` | | Block addresses on threat lists |
| `security.blocklists.sources` | `[]` | | Lists added to the built-in `firehol_level1`, which is always active |
| `security.blocklists.message` | `""` | | Text a blocked visitor sees; empty uses the translated `errors.forbidden` |
| `security.ip_block.enabled` | `true` | | Temporarily block IPs that abuse the server |
| `security.ip_block.first_duration` | `1h` | minutes | How long the first block lasts |
| `security.ip_block.max_duration` | `7d` | minutes | Longest a repeat offender is blocked |
| `security.account_lockout.soft.attempts` | `5` | | Failed logins on one account that start a short lock |
| `security.account_lockout.soft.duration` | `15m` | minutes | Length of the short lock |
| `security.account_lockout.hard.attempts` | `10` | | Failed logins that start a long lock |
| `security.account_lockout.hard.duration` | `1h` | minutes | Length of the long lock |
| `security.account_lockout.permanent.attempts` | `15` | | Failed logins that lock the account until an admin unlocks it or the password is reset |
| `security.password.min_length` | `8` | | Shortest password |
| `security.password.require_uppercase` | `false` | | Require an uppercase letter |
| `security.password.require_lowercase` | `false` | | Require a lowercase letter |
| `security.password.require_number` | `false` | | Require a digit |
| `security.password.require_special` | `false` | | Require a symbol |
| `security.password.max_age` | `0` | days | Force a password change after this long; `0` never |
| `security.password.history` | `0` | | Number of old passwords that cannot be reused |
| `security.tokens.default_expiry` | `0` | minutes | How long a new token works (users, organizations and admins); `0` never expires. An organization token must expire, so `0` gives it `org.tokens.max_expiry` |
| `security.tokens.max_expiry` | `365d` | minutes | Longest lifetime of a token that has one; a token with no expiry is not capped |
| `security.allowlist` | `[]` | | IPs and CIDR ranges that skip blocklists, country rules and rate limits; entries are `cidr` with an optional `description`, or a bare string ("Allowlist", PART 12) |
| `security.encryption_key` | `""` | | Key that encrypts stored secrets (base64, 32 bytes); generated at first run, never edited by hand (secret) |
| `security.reports.retention` | `365d` | days | How long closed security reports are kept |
| `mfa.admin_required` | `false` | | Admins must use two-factor login |
| `mfa.user_required` | `false` | | Users must use two-factor login |
| `mfa.methods` | `[totp, passkey]` | | Second factors offered: `totp`, `passkey`, at least one |

#### `restore.*`, `proxy.*`: Restore and proxy

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `restore.max_archive_size` | `20GB` | megabytes | Largest backup file that can be restored |
| `restore.max_expanded_size` | `50GB` | megabytes | Largest size a backup may unpack to |
| `proxy.trusted` | `[]` | | Extra proxy addresses whose forwarded headers are believed (the always-trusted ranges are never listed) |
| `proxy.ip_header` | `auto` | | Header carrying the visitor's IP; `auto` tries the common ones ("Client IP Detection") |

#### `user.*`, `org.*`, `auth.*`: Accounts

| Key | Default | Description |
|-----|---------|-------------|
| `user.registration.mode` | `open` | `open` sign-up, or `private` (an admin adds users) |
| `user.registration.require_email_verification` | `true` | New e-mail addresses must be confirmed, while mail works |
| `user.registration.allowed_email_domains` | `[]` | Only these e-mail domains may sign up; empty allows all |
| `user.registration.blocked_email_domains` | `[]` | These e-mail domains may not sign up |
| `user.reserved_names` | `[]` | Extra user names nobody may take |
| `org.creation.mode` | `open` | Who may create organizations: `open`, `invite`, `admin_only` or `disabled` |
| `org.members.require_mfa` | `false` | Every organization requires two-factor login of its members; an organization may also turn it on for itself, never off |
| `org.tokens.max_expiry` | `365d` | Longest lifetime of an organization token, which always expires (bare number: minutes); the smaller of this and `security.tokens.max_expiry` wins |
| `auth.oidc.providers` | `[]` | OpenID Connect logins; listing one turns OIDC on |
| `auth.ldap.providers` | `[]` | LDAP logins; listing one turns LDAP on |
| `auth.saml.providers` | `[]` | SAML logins; listing one turns SAML on; when a provider sets both metadata URL and XML, the URL wins |

### External identity providers

Provider lists are keyed by `name`; adding a provider entry turns on that
provider family. There is no separate family-level `enabled` key. Provider
settings saved through the admin panel are hot-reloaded. Secret values are
write-only and stored encrypted in `secrets.yml`.

Every provider requires a lowercase `name` (1–64 characters from
`[a-z0-9_-]`). `enabled` defaults to `true`; `display_name` defaults to
`name`; `auto_register` defaults to `false`; and username conflict handling
defaults to `prompt_on_first_login` with custom first-login names allowed.
`admin_groups` defaults to `[]`, `role_mapping` to `{}`, and group matching
does not grant admin unless a group is listed. Provider family specifics are:

- **OIDC:** `issuer`, `client_id`, and `client_secret` are required. Scopes
  default to `openid`, `profile`, and `email`, with `groups` added when group
  mapping is configured. Claim mappings default to `preferred_username`,
  `email`, `name`, and `groups`. Clock skew defaults to `2m`, token refresh
  to `15m`, RP-initiated logout and session revocation on provider deletion
  to `true`, and back-channel logout to `false`.
- **LDAP:** `server`, `base_dn`, and `user_filter` are required. A
  `bind_password` is required when `bind_dn` is supplied; otherwise the
  default is anonymous bind. `attributes.unique_id` is detected when empty.
  TLS defaults to `starttls` with certificate verification enabled.
- **SAML:** one of `idp_metadata_url` or `idp_metadata_xml` is required; if
  both are supplied, the URL wins. `sign_requests` defaults to `true`, clock
  skew to `2m`, and NameID format to the persistent identifier. The provider
  key-defaults section marks `sp_entity_id` and `acs_url` as required, while
  the SAML certificate lifecycle section says they are derived from the
  startup URL when omitted. This conflict is recorded in the AI.md issue log
  pending specification correction.

PKCE, OIDC `state` and `nonce`, and the fixed OIDC discovery, LDAP transport,
and SAML certificate timings are enforced behavior, not configuration keys.
The full provider lifecycle and validation rules are in AI.md PART 17.

#### `notify.*`, `contact.*`: Notifications and contacts

| Key | Default | Description |
|-----|---------|-------------|
| `notify.email.smtp.host` | `""` | Mail server; empty looks for a local one |
| `notify.email.smtp.port` | `587` | Mail server port |
| `notify.email.smtp.user` | `""` | Mail account |
| `notify.email.smtp.password` | `""` | Mail password (secret) |
| `notify.email.smtp.tls.mode` | `auto` | `auto`, `starttls`, `tls` or `none` |
| `notify.email.from.name` | `""` | Sender name; empty uses the title |
| `notify.email.from.address` | `""` | Sender address; empty is `no-reply@{fqdn}` |
| `notify.email.events` | `[backup_failed, ssl_expiring, ssl_renewal_failed, security_alert, scheduler_error, token_regenerated, update_installed, update_failed, update_staged, welcome, maintenance_entered, maintenance_recovered]` | Events e-mailed to admins; also listable: `startup`, `shutdown`, `backup_complete`, `ssl_renewed`, `update_available`. Required Security events are always sent and are not listed; `security_alert` (the other security notices) is not one of them |
| `notify.disk_low.threshold` | `85` | Warn when the disk is this percent full; `0` turns the warning off |
| `contact.admin.email` | `"webmaster@{fqdn}"` | Where server alerts go; never shown publicly; the first Server Admin's address replaces it on first install |
| `contact.security.email` | `"security@{fqdn}"` | Public address for vulnerability reports |
| `contact.abuse.email` | `"abuse@{fqdn}"` | Public address for abuse reports; `""` falls back to general, then admin |
| `contact.general.email` | `""` | Public general address; empty shows none, and mail for this role goes to the admin address |
| `contact.postmaster.email` | `"postmaster@{fqdn}"` | Where mail-system problems go, never public; `""` falls back to the admin address |
| `contact.dpo.name` | `""` | Data protection officer's name |
| `contact.dpo.email` | `""` | Data protection officer's address |
| `contact.{role}.webhooks.{transport}` | `""` | Chat or web address that also receives that role's messages; `{transport}` is `telegram`, `discord`, `slack`, `generic` or one IDEA.md declares, with its signing secret in the sibling `{transport}_secret`; `{role}` is `admin`, `security`, `abuse` or `general` |

#### `scheduler.*`: Scheduler

Only tasks an operator may turn off have `enabled`; every other task always runs on its fixed schedule ("Built-in Tasks").

| Key | Default | Description |
|-----|---------|-------------|
| `scheduler.timezone` | `America/New_York` | Time zone task times are written in |
| `scheduler.geoip_update.enabled` | `true` | Keep the country database up to date |
| `scheduler.geoip_update.schedule` | random minute on Sunday from 03:00 to 05:59 | When (cron or `@every {duration}`); saved at first run |
| `scheduler.blocklist_update.enabled` | `true` | Keep threat lists up to date |
| `scheduler.blocklist_update.schedule` | random minute from 03:00 to 05:59 | When |
| `scheduler.cve_update.enabled` | `true` | Keep the vulnerability database up to date |
| `scheduler.cve_update.schedule` | random minute from 03:00 to 05:59 | When |
| `scheduler.update_check.enabled` | `true` | Check for new releases |
| `scheduler.update_check.schedule` | random minute from 03:00 to 05:59 | When |
| `scheduler.public_ip_refresh.enabled` | `true` | Look up the server's public IP address for links |
| `scheduler.backup_daily.enabled` | `true` | Make a daily backup |
| `scheduler.backup_daily.schedule` | `"0 2 * * *"` | When |
| `scheduler.backup_hourly.enabled` | `false` | Also make hourly incremental backups |
| `scheduler.backup_hourly.schedule` | `"@hourly"` | When |

#### `builds.*`: Builds (only a feature that builds user-supplied source)

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `builds.egress_proxy` | `""` | | Upstream proxy URL, the build's only route out; empty gives the build no network |
| `builds.egress_proxy_token` | `""` | | Bearer token that proxy requires (secret) |

#### `backup.*`, `update.*`, `cli.*`: Backups, updates, CLI

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `backup.dir` | `{backup_dir}` | | Where backups are written (`--backup`, then `BACKUP_DIR`, then this key) |
| `backup.retention.daily` | `1` | copies | Daily full backups kept (1-365) |
| `backup.retention.weekly` | `0` | copies | Weekly backups kept (0-52) |
| `backup.retention.monthly` | `0` | copies | Monthly backups kept (0-12) |
| `backup.retention.yearly` | `0` | copies | Yearly backups kept (0-10) |
| `backup.retention.max_size` | `"10%"` | megabytes | Most space all backups may use: a percent with `%`, or a size; `0` is unlimited |
| `backup.encryption.password` | `""` | | Setting it encrypts backups (secret) |
| `update.branch` | `stable` | | Release channel: `stable`, `beta` or `devel` |
| `update.auto_install` | `false` | | Install updates instead of only announcing them; needs the update check |
| `update.defer` | `0` | duration; a bare number is days | Wait this long after a release before installing it |
| `update.min_version.cli` | `""` | | Oldest CLI accepted; empty accepts any |
| `update.min_version.agent` | `""` | | Oldest agent accepted; empty accepts any |
| `cli.binary_download.require_auth` | `false` | | A token is needed to download the CLI |

#### `tor.*`, `i2p.*`, `geoip.*`: Overlay networks and countries

| Key | Default | Description |
|-----|---------|-------------|
| `tor.enabled` | `true` | Run a `.onion` service when the `tor` binary is found |
| `tor.binary` | `""` | Path to the `tor` binary; empty finds it |
| `tor.contact_email` | `""` | The only address shown to Tor visitors |
| `tor.publish_address` | `false` | Show the `.onion` address on public pages and discovery |
| `tor.outbound` | `false` | Send this server's outgoing requests through Tor |
| `tor.allow_user_outbound` | `true` | Users may choose Tor for requests made for them |
| `i2p.enabled` | `false` | Run an I2P site; the default is `true` in an application container |
| `i2p.binary` | `""` | Path to `i2pd`; empty finds it |
| `i2p.sam_address` | `""` | External I2P router (`host:port`) used when `i2pd` is not installed |
| `i2p.publish_address` | `false` | Show the `.b32.i2p` address publicly |
| `geoip.deny_countries` | `[]` | Country codes to block |
| `geoip.allow_countries` | `[]` | Only these countries get in; overrides the deny list |
| `geoip.unknown` | `allow` | `allow` or `block` visitors with no known country |
| `geoip.tor` | `allow` | `allow` or `block` visitors on the `.onion` address |
| `geoip.content_restrictions` | `{}` | Content hidden per country code |
| `geoip.presets` | `{}` | Named country lists reused in allow and deny |

#### `privacy.*`, `compliance.*`: Privacy and compliance

| Key | Default | Description |
|-----|---------|-------------|
| `privacy.data.sold` | `false` | User data is sold; changes the notices and adds an opt-out |
| `privacy.data.stored_on_server` | `true` | The privacy page says data stays on this server |
| `privacy.data.sharing` | the three conditions of "Privacy & Consent" | Sharing conditions listed on the privacy page |
| `privacy.retention.period` | the retention text of "Privacy & Consent" | Privacy page text on how long data is kept; it deletes nothing |
| `privacy.consent.message` | the banner text of "Privacy & Consent" | Cookie banner text |
| `privacy.consent.message_sold` | the sale banner text of "Privacy & Consent" | Banner text used when data is sold |
| `privacy.consent.policy_url` | `"/server/privacy"` | Where the banner's privacy link goes |
| `privacy.consent.policy_version` | `"1"` | Recorded with each consent; raise it when the policy changes |
| `privacy.cookies.preferences_enabled` | `true` | Offer the preference cookie choice |
| `privacy.cookies.analytics_enabled` | `true` | Offer the analytics cookie choice |
| `privacy.third_party.services` | `[]` | Outside services listed on the privacy page; enabled ones are added automatically |
| `compliance.standards` | `[]` | Standards to enforce: `gdpr`, `ccpa`, `hipaa`, `soc2`, `pci_dss`, `iso27001`, `fedramp`, `lgpd`, `pipeda`, `appi`, `pdpa_th`, `pdpa_sg`; each one's effects are in "Compliance Limits" and "Compliance-Specific Behaviors"; an empty list written here is a real value (every standard off) and overrides lower layers |

An option of one standard, such as a GDPR region allow-list, is not a template key: a project that needs one declares it in IDEA.md `## Business logic`.

#### `analytics.*`, `maps.*`: Outside services

| Key | Default | Description |
|-----|---------|-------------|
| `analytics.provider` | `""` | `google`, `matomo`, `piwik`, `owa`, `fathom`, `plausible`, `umami`, `simple`, `cloudflare`; empty or `none` is off |
| `analytics.id` | `""` | Your site ID at that service |
| `analytics.url` | `""` | Address of a self-hosted analytics server (required for matomo, piwik, owa, umami) |
| `maps.provider` | `openstreetmap` | `openstreetmap`, `custom` or `off`; maps exist only when IDEA.md declares one |
| `maps.tile_url` | `"https://tile.openstreetmap.org/{z}/{x}/{y}.png"` | Where map images come from |
| `maps.attribution` | `"© OpenStreetMap contributors"` | Credit line shown on the map |
| `maps.proxy` | `false` | The server fetches map images, so no visitor contacts the provider (required for Tor and I2P visitors) |
| `maps.geocoder_url` | `"https://nominatim.openstreetmap.org"` | Service that turns addresses into coordinates |

#### `seo.*`: Search and link previews

| Key | Default | Description |
|-----|---------|-------------|
| `seo.keywords` | `[]` | Page keywords |
| `seo.author` | `""` | Author name in page metadata |
| `seo.title_separator` | `" - "` | Text between title and tagline in `<title>` |
| `seo.meta_tags` | `{}` | Your own extra meta tags |
| `seo.canonical_url` | `""` | Preferred address search engines should index; empty uses the request origin |
| `seo.noindex` | `false` | Ask search engines not to index; the sitemap and feeds are still served |
| `seo.opengraph.enabled` | `true` | Send OpenGraph link-preview tags |
| `seo.opengraph.image` | `""` | Preview image |
| `seo.opengraph.site_name` | `""` | Preview site name; empty uses the title |
| `seo.twitter.enabled` | `true` | Send Twitter card tags |
| `seo.twitter.card` | `summary_large_image` | `summary` or `summary_large_image` |
| `seo.twitter.site` | `""` | Your site's @handle |
| `seo.twitter.creator` | `""` | The content author's @handle |
| `seo.verification.google`, `.bing`, `.yandex`, `.baidu`, `.pinterest`, `.facebook` | `""` | Ownership code that service gave you |
| `seo.verification.custom` | `[]` | Other verification tags |
| `seo.feed.title` | `""` | Feed name; empty uses the title |

#### `page.*`, `i18n.*`, `domains.*`, `healthz.*`, `cluster.*`: Pages, languages, domains, health, cluster

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `page.contact.enabled` | `true` | | Show the public report form (security, abuse, DMCA, privacy) |
| `page.contact.captcha.provider` | `simple` | | `simple`, `recaptcha` or `hcaptcha` |
| `page.contact.captcha.site_key` | `""` | | Public key from the captcha service |
| `page.contact.captcha.secret_key` | `""` | | Secret key from the captcha service (secret) |
| `page.contact.success_message` | `"Thank you for your message. We'll respond soon."` | | Message after the form is sent |
| `page.help.content` | `""` | | Help page text (Markdown) |
| `i18n.default_language` | `en` | | Language when the visitor has no preference |
| `i18n.available_languages` | `[en, es, fr, de, it, ar]` plus every embedded extra locale | | Languages offered; the six required ones cannot be removed, and every extra locale the project embeds is added |
| `domains.max_per_user` | `5` | | Custom domains per user; `0` unlimited |
| `domains.max_per_org` | `20` | | Custom domains per organization; `0` unlimited |
| `domains.allow_apex` | `true` | | Allow bare domains like `example.com` |
| `domains.allow_wildcard` | `false` | | Allow `*.example.com` |
| `domains.reserved` | `["localhost", "*.local", "*.test", "*.example", "*.invalid"]` | | Domains nobody may claim |
| `domains.blocked_patterns` | `[".*\\.(gov\|mil\|edu)$"]` | | Patterns of domains that are refused |
| `healthz.root_alias` | `false` | | Also answer health checks at `/healthz` |
| `cluster.prune_after` | `1h` | hours | Drop a node silent this long; `0` never |
| `cluster.node_id` | (generated) | | This node's unique ID (node-local) |
| `cluster.display_name` | `""` | | This node's name in the admin panel (node-local) |
| `cluster.public_url` | `""` | | This node's own address (node-local) |

#### Recorded state (written by the server, not settings)

The server writes these beside the settings. They are never edited by hand, never in the admin panel as settings, and never removed as unknown keys.

| Key | File | What it records |
|-----|------|-----------------|
| `server.spec_version` | `server.yml` and `server.db` | The `%Y%m%d%H%M` of this specification the install was set up with ("No Migrations") |
| `security.encryption_key_version` | `secrets.yml` | Version of the at-rest key, raised by each rotation |
| `security.encryption_key_rotated_at` | `secrets.yml` | UTC time of the last rotation |

### Fixed Clear-Site-Data values

Clear-Site-Data behavior is defined by project constants, not by `server.yml` keys or admin settings. Caslink uses the AI.md defaults: clear cache and storage on logout, account-deletion request, and consent withdrawal; do not reload other open tabs on token revocation. The `cookies` directive is never sent.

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
terminal:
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

Offline `--maintenance backup` includes the referenced database, cache, and
syslog TLS files plus an external `ssl.cert` or `ssl.key`. Use `--include-ssl`
to include the full `{config_dir}/ssl/` directory or `--include-data` to include
all of `{data_dir}/`; required databases and `{data_dir}/assets/` are included
without that flag. Restores put referenced connection TLS files back under
`{config_dir}/ssl/`, preserve syslog filenames, and set private TLS keys to
`0600`.

Backups are skipped when disk usage exceeds the specification's fixed 90
percent threshold; it is not a configuration key. Rotated non-audit logs use
`logging.retention` in the configuration key reference. Audit archives use
their separate `logging.audit_log.retention` setting and compliance minimums.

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
| `CASLINK_OUTPUT_COLOR` | `terminal.color` | `auto`, `yes`, or `no`; overridden by `--color` |
| `CASLINK_OUTPUT_EMOJI` | `terminal.emoji` | Boolean emoji preference |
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

Set `server.base_path` or pass `--baseurl /myproject` when the application is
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
  user: caslink
  tls:
    mode: ""
    ca: ""
    cert: ""
    key: ""
  # Always-on SQLite mirror when the primary database is remote.
  cache:
    type: memory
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
| `db.user` | String | `caslink` | Yes | Set the database user name. |
| `db.password` | Secret string | Empty | Yes | Set the database password in `secrets.yml`. |
| `db.token` | Secret string | Empty | Yes | Set the libSQL authentication token in `secrets.yml`. |
| `db.tls.mode` | TLS mode | Empty (driver default) | Yes | Select database TLS and certificate verification behavior. |
| `db.tls.ca` | File name | Empty | Yes | Select a private CA file for the database connection. |
| `db.tls.cert` | File name | Empty | Yes | Select the client certificate for the database connection. |
| `db.tls.key` | File name | Empty | Yes | Select the client private key for the database connection. |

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

#### Database clustering

Database clustering is optional and configured with `db.cluster.*`. Without
those keys the application uses its single configured database. A cluster
member is a remote database copy; SQLite is not a member because the local
SQLite mirror is used for backup and remote-outage service. Each member can
use PostgreSQL, MySQL/MariaDB, SQL Server, or libSQL. Use `url`, or the same
connection fields as `db.*`, plus `sync` (default `true`). Number members when
two or more use the same type. With a local SQLite primary, the first member
in configured order becomes primary; a configured remote `db.url` remains
primary and the members are copies.

Writes go to the primary and are copied asynchronously in commit order. A
member with `sync: false` is a manual copy and is not promoted. When the
primary fails, the application promotes the healthy synchronized member with
the greatest applied sequence. Database clustering is distinct from
application-node clustering. See the database clustering specification for
replication, recovery, and failover behavior.

### Cache server

Cache server settings use `db.cache.*` and follow the database connection
restart rules. Credentials are stored in `secrets.yml`; TLS file names resolve
inside `{config_dir}/ssl/`.

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `db.cache.type` | Enum | `memory` | Yes | Select `none`, `memory`, `valkey`, or `redis`. |
| `db.cache.url` | Connection URL | Empty | Yes | Configure the complete cache connection; URL credentials are moved to `secrets.yml`. |
| `db.cache.host` | Host or Unix socket | `localhost` | Yes | Set the cache host or socket path when no URL is used. |
| `db.cache.port` | Integer | `6379` | Yes | Set the cache listener port. |
| `db.cache.user` | String | Empty | Yes | Set the optional cache ACL user. |
| `db.cache.password` | Secret string | Empty | Yes | Set the cache password in `secrets.yml`. |
| `db.cache.db` | Integer | `0` | Yes | Select the Redis-compatible logical database. |
| `db.cache.tls.mode` | TLS mode | Empty | Yes | Select cache TLS behavior; empty follows the URL scheme. |
| `db.cache.tls.ca` | File name | Empty | Yes | Select a private CA file for the cache connection. |
| `db.cache.tls.cert` | File name | Empty | Yes | Select the client certificate for the cache connection. |
| `db.cache.tls.key` | File name | Empty | Yes | Select the client private key for the cache connection. |
| `db.cache.pool_size` | Integer | `10` | Yes | Set the maximum cache connection pool size. |
| `db.cache.timeout` | Duration | `5s` | Yes | Set the cache operation timeout. |
| `db.cache.key_prefix` | String | `caslink:` | Yes | Prefix application cache keys. |
| `db.cache.cluster_nodes` | String list | Empty | Yes | List nodes used by Valkey/Redis Cluster; a non-empty list enables cluster mode. |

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
endpoint limits are fixed and do not have separate configuration keys.
Unknown configuration keys are removed silently from `server.yml`, `server.d/`
drop-ins, and `cli.yml` when loaded. Before an editable file is rewritten, its
original bytes are saved beside it as a private `.bak` file; comments are kept
in the cleaned file. An unparseable or unwritable file is left in place, and
unknown keys are ignored for that run. Rate-limit settings use only the `limit`
section shown above.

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

The Scheduler page exposes the schedule and enabled keys listed above.
`public_ip_refresh` accepts only `enabled`. Retry policy and task deadlines are
fixed by AI.md; they are not configuration keys. Unknown task IDs and settings
are removed with a warning.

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
    threshold: 85
```

The built-in `scheduler.disk_check` task runs every five minutes by default.
An alert repeats after the configured interval while usage stays above the
threshold. Recovery clears the alert after usage falls five percentage points
below the threshold.

```yaml
notify:
  email:
    smtp:
      host: ""
      port: 587
      user: ""
      tls:
        mode: auto
    from:
      name: ""
      address: ""
    events:
      backup_failed: true
      ssl_expiring: true
      ssl_renewal_failed: true
      security_alert: true
      scheduler_error: true
      token_regenerated: true
      update_installed: true
      update_failed: true
      update_staged: true
      welcome: true
      maintenance_entered: true
      maintenance_recovered: true
```

The SMTP password is stored in `secrets.yml` under `notify.email.smtp.password`. Email availability is determined by the startup/reload SMTP connection check. Email is disabled when SMTP is unavailable or the public FQDN cannot be resolved.

The admin notification settings page controls the event list and disk warning threshold. The Email page controls SMTP and sender settings. Per-account email preferences apply to supported user events; email delivery requires working SMTP.

### GeoIP

```yaml
geoip:
  deny_countries: []
  allow_countries: []
  unknown: allow
  tor: allow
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
metric:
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

The Prometheus and Grafana tokens (`metric.prometheus.token` and `metric.grafana.token`) and the Loki delivery-status token (`metric.loki.token.pull`) are generated into `secrets.yml` with owner-only permissions when missing. The remote Loki push token or Basic credentials are set by the operator in `secrets.yml`. The push URL must end in `/loki/api/v1/push`; HTTP is allowed only for loopback or private-network destinations. The root `/metrics` aliases are enabled by default. Set `metric.allow_unauthenticated` only on a network firewalled from untrusted clients. Metrics endpoints remain internal-only; restrict them at the reverse proxy or firewall level.

### Tor

The hidden service starts when `tor.enabled` is `true` (the default) and a Tor
executable is available. Set it to `false` to keep the service stopped. A
blank `binary` is auto-detected from `PATH`. `expose` controls whether the
known onion address is published through public discovery, the shared footer,
and an Onion-Location meta on eligible clearnet HTML pages; it does not control
whether Tor starts. The meta is omitted from onion/I2P and error responses.
The admin page and API edit only `enabled`, `use_network`, and
`allow_user_preference`; the remaining Tor configuration values, including
`expose`, are configuration-only. The service uses an app-owned Tor process
and dedicated configuration/data directories.

```yaml
tor:
  enabled: true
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
    # open allows self-registration; private requires admin invite or creation.
    mode: open
    require_email_verification: true
    allowed_email_domains: []
    blocked_email_domains: []
    # Extra names Regular Users cannot register; extends the built-in list.
    reserved_names: []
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
server:
  features:
    billing:
      enabled: false
    custom_domains:
      enabled: true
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

Configure tracking with the root `analytics.provider`, `analytics.id`, and
`analytics.url` keys in the configuration key reference. There is no
`caslink.analytics` section or analytics retention setting.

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
    honor_gpc: true
    # Honor DNT: 1 as a privacy opt-out.
    honor_dnt: false
    # Opt in to reloading open tabs on token-revocation responses.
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

The append-only audit log uses one OCSF 1.10.0 JSON object per line by default,
or CEF when selected, with a hash chain over each exact stored line. Email
addresses are always masked and credential-like fields are redacted. Audit
logging and event categories cannot be disabled; username masking and request
user-agent capture use `logging.audit_log.*` settings:

Known event names use the class and activity listed in AI.md PART 11. An
unlisted failure uses OCSF Application Error (`6008`, activity `1`); any other
unlisted event uses Entity Management (`3004`, activity `99`) and records its
name in `activity_name`.

```yaml
logging:
  audit_log:
    file: audit.log
    format: ocsf
    rotate: daily
    retention: 0
    group: ""
    mask_usernames: false
    include_user_agent: true
  compress: true
```

The admin audit viewer shows the configured retention policy and supports
category, severity, result, date, actor, and event filters with JSON or CSV
downloads. It does not filter by or display client IP because audit records do
not contain client addresses.
Rotation runs through the built-in scheduler, follows UTC daily, weekly,
monthly, yearly, or size triggers, and accepts combinations such as
`weekly,50MB`. Retention accepts `0`, a rotated-file count, an age such as
`30d`, `4w`, or `6mo`, or `forever`. The optional `logging.audit_log.group`
setting applies only in system mode. It names an
existing group; the server never creates groups. With a valid group, the log
directory is `2750` and `audit.log` is `0640` so group members can read it. If
the group is unset, invalid, or unknown, the directory remains `0755` and the
audit file is `0600`; an unknown group logs one warning. User mode ignores a
nonempty group setting, logs one warning, and keeps the directory `0700` and
the audit file `0600`.

## Remote syslog

Remote syslog delivery is separate from selecting
`logging.security_log.format: syslog`: the format choice controls local
`security.log`, while a nonempty `logging.syslog.address` forwards access,
server, error, audit, and security records through the
configured transport. Delivery uses a bounded asynchronous queue; when it
fills, the newest record is dropped and counted by
`caslink_log_remote_dropped_events_total`. Debug records are forwarded only
when `logging.syslog.debug` is enabled. Transient failures retry with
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

`--mode debug` or `MODE=debug` selects the distinct `debug` application mode and defaults the debug flag on. Explicit `--debug` or any non-empty `DEBUG` value overrides that default; for example, `MODE=debug DEBUG=false` keeps mode `debug` while disabling debug endpoints. `MODE=development` alone does not enable them. When enabled, every `/debug/*` route requires `Authorization: Bearer <server.operator_token>`; without the operator token the request is unauthorized. The token enables access but does not bypass any other authentication or security checks.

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

The server starts the dedicated loopback backend only after the regular HTTP listener is serving. It prefers an available `i2pd` binary and otherwise connects to the configured external SAM bridge. Destination keys are persisted under the configured data directory. `expose` controls whether the eepsite address appears in public autodiscovery and health responses. Health endpoints are public and report normalized status; the hostname is included only when `expose` is true. `expose` is configuration-only and is not shown or returned by the admin page or API; those surfaces edit `enabled`, `binary`, and `sam_address` while reporting operational details.
