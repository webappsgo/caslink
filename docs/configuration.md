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
| `{config_dir}/server.d/*.yml` | Optional overrides in byte-wise filename order; `.yml` and `.yaml` files count. Hidden files, backups, other extensions, and subdirectories are ignored. |
| `{config_dir}/server.d/cluster.yml` | Generated cluster settings, applied after all hand-written drop-ins in Cluster Mode. |
| `{config_dir}/secrets.yml` | The single credentials file, merged after configuration files. |

## Precedence

Settings are merged from lowest to highest priority:

`built-in defaults` → `server.yml` → `server.d/` drop-ins in byte-wise name order → `server.d/cluster.yml` (Cluster Mode only) → `secrets.yml` → every-start environment variables → command-line flags.

For example, if `server.port` is `8080` in `server.yml`, `8443` in
`server.d/20-listener.yml`, and `9000` in `server.d/cluster.yml`, Cluster Mode
uses `9000`. Outside Cluster Mode it uses `8443`.

## Missing, empty, and invalid values

Missing or `null` values do not set a key. Empty values (`""`, `[]`, `{}`)
also fall through to the next lower layer, except where a setting defines an
empty value as meaningful: `web.cors: ""` disables CORS, and an empty
`web.security.keyservers` list disables public-key publication. Invalid values
are ignored with one warning naming the file, line, and key; the next lower
layer applies. A malformed file is skipped at startup; while running, its last
good copy remains active. Invalid configuration values normally do not stop
startup. A rejected database URL instead starts the server in maintenance mode
without substituting another database.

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
| `DOMAIN` | Supplies the public hostname or hostname list. |
| `HOSTNAME` | Fallback hostname when resolving the public address. |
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

Listener, hostname, mode, API version, base URL, database, cache, SSL, and
trusted-proxy settings are node-local. Other settings are shared through the
database and each node's generated `server.d/cluster.yml`. Hand-written
`server.yml` and drop-ins are not synchronized. A local value for a shared key
is shadowed by the generated cluster file and has no effect. Credentials sync
separately through the encrypted secrets synchronization.

## Upgrading

When `server.d/` does not exist and the legacy `yaml.d/` directory does, the
server renames `yaml.d/` to `server.d/` once without changing its files. If
both directories exist, `server.d/` is used and `yaml.d/` is ignored with one
warning per start. Legacy setting names are renamed in place and a byte-for-
byte `.bak` copy is kept beside the changed file.

## Configuration Reference

The sections below describe configuration keys, environment variables, and
the files that own them. Changes take effect immediately where supported;
database, cache, and other restart-required settings need a service restart.

## CLI Flags

Short flags: only `-h` (help) and `-v` (version). All other flags use long form.

| Flag | Default | Description |
|------|---------|-------------|
| `-h`, `--help` | — | Show help and exit |
| `-v`, `--version` | — | Show version, commit, and build date |
| `--mode MODE` | `production` | Application mode: `production` or `development` |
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
| `--status` | — | Query the running server's `/healthz`, print health, and display the persisted update result without checking for releases |
| `--service CMD` | — | Service management: `start`, `stop`, `restart`, `reload`, `--install`, `--uninstall`, `--disable`, `--help` |
| `--daemon` | — | Detach from the terminal (daemonize) |
| `--debug` | — | Enable debug mode (verbose logging, pprof endpoints) |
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

Restore limits belong in `server.d/maintenance.yml` under `server.restore`:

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

The configured disk-usage limit is stored in `server.d/maintenance.yml`:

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

Update settings are stored under `server.update` in the owning configuration
drop-in (`server.d/maintenance.yml`). The release channel is `stable`, `beta`,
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

The CLI download directory and optional authentication requirement belong in
`server.d/maintenance.yml`:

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
| `DEBUG` | `true` | Enable debug mode when set to a truthy value |
| `PORT` | `8080` or `8080,8443` | Listen on one port or HTTP,HTTPS ports |
| `LISTEN` | `0.0.0.0` | Listen address |
| `DOMAIN` | `example.com` | Public hostname allowlist; the first valid entry is the primary URL hostname |
| `CASLINK_OUTPUT_COLOR` | `auto` | Server and CLI color preference: `auto`, `yes`, or `no`; applies only on a TTY |
| `CASLINK_OUTPUT_EMOJI` | unset | Server and CLI emoji preference; accepts a boolean and applies only on a non-dumb TTY |
| `I2P_ENABLED` | `true` | Override the configured I2P eepsite state |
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
  # Omit to select and persist an available port in 64000-64999.
  port: 64580
  # Listen address; use "0.0.0.0" for IPv4-only.
  address: "[::]"
  # production | development
  mode: production
  # Detected hostname for operator reference only; set DOMAIN to choose the public hostname.
  fqdn: ""
  # URL path prefix; trusted reverse-proxy prefix headers take precedence.
  baseurl: /
  # Version segment for API routes.
  api_version: v1
  # Admin UI URL segment.
  admin_path: administration
  daemonize: false
  pidfile: true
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
```

SQLite is the default. Its files are `server.db` and `users.db` under
`DATABASE_DIR`, or under `{data_dir}/db` when the variable is unset. The
container image sets `DATABASE_DIR=/data/db/sqlite` explicitly. Two database
files are created:

- `server.db` — server config, admin sessions, audit log, scheduler state
- `users.db` — users, API tokens, sessions, custom domains, organizations, URLs,
  click records, daily click aggregates, and QR-code cache rows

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
skippable tasks under `server.scheduler.tasks`:

```yaml
server:
  scheduler:
    timezone: America/New_York
    catch_up_window: 1h
    tasks:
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

The daily task writes a dated full archive and the cumulative
`caslink-daily.tar.gz[.enc]` incremental. The optional hourly task is disabled
by default; enable `server.scheduler.tasks.backup_hourly.enabled` to maintain the single cumulative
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

IP-block history retention belongs in `server.yml` or a `server.d/` drop-in. The setting
defaults to 90 days and accepts values from 1 through 3650; active blocks and
permanent blocks are retained.

```yaml
# server.d/security.yml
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
      enabled: true
      max_domains_per_user: 5
      max_domains_per_org: 20
      require_ssl: true
      allow_apex: true
      allow_subdomain: true
      allow_wildcard: false
    federation:
      enabled: false
    totp_issuer: Caslink
    webauthn_display: Caslink
```

### URL Shortening

```yaml
caslink:
  url:
    min_random_length: 6
    max_custom_length: 50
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
`server.logs.audit`:

```yaml
server:
  logs:
    audit:
      enabled: true
      format: json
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
The optional `server.logs.audit.group` setting belongs in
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

Debug diagnostics are enabled only by the explicit `--debug` flag or `DEBUG=true`, regardless of application mode. `MODE=development` alone does not enable them. When enabled, every `/debug/*` route requires `Authorization: Bearer <server.token>`; without the operator token the request is unauthorized. The token enables access but does not bypass any other authentication or security checks.

The authenticated debug routes include `/debug/pprof` and its profiles (`/debug/pprof/heap`, `/goroutine`, `/allocs`, `/block`, `/mutex`, `/threadcreate`, `/cmdline`, `/profile`, `/symbol`, and `/trace`), `/debug/vars`, `/debug/config`, `/debug/routes`, `/debug/cache`, `/debug/db`, `/debug/scheduler`, `/debug/memory`, `/debug/goroutines`, `/debug/error500`, and `/debug/components`. Configuration and process diagnostics redact secret values; command-line diagnostics expose only the executable name. All debug routes return 404 while debug is disabled.

## I2P eepsite

The server can publish the HTTP application through an I2P eepsite. `server.i2p.enabled` defaults on in application containers and off on hosts. System containers running systemd or OpenRC count as hosts, so I2P stays off there unless explicitly enabled. An explicit YAML value overrides that computed default. At runtime, `I2P_ENABLED` overrides YAML, and the `--i2p` command-line flag has highest precedence; `--i2p=false` explicitly disables the feature.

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
