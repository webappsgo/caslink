# Installation

## Docker (Recommended)

The Docker image listens on port 80 internally. Keep `/config` and `/data` in persistent directories so configuration, databases, and backups survive container replacement. The production HTTP port is bound to Docker's bridge gateway; set `CASLINK_HTTP_PORT` if 64580 is already in use. To enable dual HTTP/HTTPS listeners, set `CASLINK_CONTAINER_PORTS=80,443`, configure TLS in `/config/server.yml`, then use `https://<machine-name>:64443` (or set `CASLINK_HTTPS_PORT`):

```bash
mkdir -p /srv/caslink/config /srv/caslink/data

docker run -d \
  --name caslink \
  -e PORT="${CASLINK_CONTAINER_PORTS:-80}" \
  -p "172.17.0.1:${CASLINK_HTTP_PORT:-64580}:80" \
  -p "172.17.0.1:${CASLINK_HTTPS_PORT:-64443}:443" \
  -v /srv/caslink/config:/config:z \
  -v /srv/caslink/data:/data:z \
  ghcr.io/webappsgo/caslink:latest
```

Open `http://172.17.0.1:64580/server/administration/setup` to run first-run setup when using the default admin path (`administration`). If `server.admin_path` is customized, replace `administration` with that path. Back up `/srv/caslink/config` and `/srv/caslink/data` as persistent application state.

### Docker Compose

Run the shipped production Compose file from a persistent deployment directory. Its relative `volumes/` paths hold configuration and application/cache data, so keep the directory across container updates and back it up:

```bash
sudo mkdir -p /srv/caslink/volumes/config /srv/caslink/volumes/data
sudo cp docker/docker-compose.yml /srv/caslink/
cd /srv/caslink && sudo docker compose up -d
```

Inside the container the app listens on port 80. The production Compose file does not set a development mode; the server defaults to production.

### Data Paths Inside the Container

| Purpose | Container path |
|---------|----------------|
| Config (`server.yml`) | `/config/caslink/` |
| SQLite databases (`server.db`, `users.db`) | `/data/db/sqlite/` |
| Backups | `/data/backups/caslink/` |
| GeoIP databases | `/data/caslink/security/geoip/` |
| Logs | `/data/log/caslink/` |

The container image sets `DATABASE_DIR=/data/db/sqlite`. Outside an
application container, SQLite files default to `{data_dir}/db`; set
`DATABASE_DIR` to choose another SQLite directory.

## Automatic reconfiguration reset

When an installation's recorded spec version is older than the enabled reset
cutoff, a normal server start resets it without asking for confirmation. A
stale database has Caslink's application tables dropped from the configured
primary and each database-cluster member. The reset then clears the app-owned
config, data, database, cache, log, and backup contents. Local SQLite database
files and journals are kept when their database record is current. It keeps
the database connection settings, `{config_dir}/instance.lock`, config
`ssl/`, config and data `tor/` and `i2p/`, and `audit.log`, its `.anchor`, and
`{log_dir}/audit/`. App-path symlinks stay in place and are handled at their
resolved paths. Symlinks found inside an app tree are removed without
following them. Configured data, cache, log, database, and backup paths outside
the app-owned tree are left untouched and named in a warning. There is no
reset backup to restore afterwards; run setup again and reconfigure the
installation.

The required `caslink-cli` records its own spec version in `cli.yml`. Before
doing work, it resets stale client profiles and tokens, its response cache,
and its CLI logs, then starts with default settings and no saved server
connection. Run it again and configure the client. `--help`, `--version`, and
shell completions do not read, create, or reset client state. The client reset
also has no backup to restore.

If any configured remote database member cannot be reached, the reset deletes
nothing and startup enters maintenance mode. Starting again retries the
operation after connectivity is restored.

## Binary

Download the release binary for your platform from [GitHub Releases](https://github.com/webappsgo/caslink/releases/latest).

Available builds: `linux-amd64`, `linux-arm64`, `darwin-amd64`, `darwin-arm64`, `windows-amd64`, `windows-arm64`, `freebsd-amd64`, `freebsd-arm64`.

```bash
wget https://github.com/webappsgo/caslink/releases/latest/download/caslink-linux-amd64
chmod +x caslink-linux-amd64
./caslink-linux-amd64
```

On first run the binary:

1. Creates the config directory and writes a default `server.yml`.
2. Selects and persists an available port from 64000–64999 when running outside an application container. Application containers listen on port 80 internally.
3. Creates the two SQLite databases (`server.db` and `users.db`).
4. Prints the listen address and redirects the browser to `/server/{admin_path}/setup` when first-run setup is required.

### Default Paths (Linux, running as root)

| Purpose | Path |
|---------|------|
| Config | `/etc/webappsgo/caslink/` |
| Data | `/var/lib/webappsgo/caslink/` |
| Logs | `/var/log/webappsgo/caslink/` |
| PID | `/var/run/webappsgo/caslink/caslink.pid` |

### Default Paths (Linux, running as a regular user)

| Purpose | Path |
|---------|------|
| Config | `~/.config/webappsgo/caslink/` |
| Data | `~/.local/share/webappsgo/caslink/` |
| Logs | `~/.local/log/webappsgo/caslink/` |

Override any path with the corresponding CLI flag (see [Configuration](configuration.md)).

## Port Persistence

Outside application containers, the server selects an available port from 64000–64999 when no port is configured. It writes the selected port to `server.yml` and reuses it on subsequent restarts. Inside an application container, the internal port defaults to 80; the production Docker host mapping defaults to 64580. To change the server port:

```bash
# Set permanently in server.yml
caslink --port 8080

# HTTP and HTTPS listeners
caslink --port 8080,8443

# Or set in config
# server:
#   port: 8080
# Or for HTTP plus HTTPS:
#   port: "8080,8443"
```

## Service Installation

The built-in service installer detects the active service manager. Run it as root or through `sudo` to install a system service. A non-root install creates a per-user service where the platform supports one; otherwise it explains how to run the server manually and exits successfully:

```bash
# Install a system service
sudo caslink --service --install

# Control the service
caslink --service start
caslink --service stop
caslink --service restart
caslink --service reload

# Remove the system service
sudo caslink --service --uninstall
```

Linux system services use the detected system manager. A non-root install on systemd creates a `systemd --user` unit under `~/.config/systemd/user/`. On macOS it creates a launchd LaunchAgent under `~/Library/LaunchAgents/`; on Windows it creates a Task Scheduler task for the user's logon. Linux systems using OpenRC, runit, s6, or SysVinit, and BSD systems, do not have a supported per-user service manager, so a non-root install reports that no user service is available. User services run with the user's paths and can bind only to ports 1024 and higher.

On systemd, the unit is written to `/etc/systemd/system/caslink.service`. It starts with the privileges needed to prepare system paths, bind listeners, and initialize the service, then the server drops to the dedicated `caslink` system user. The service account's home is `/var/lib/webappsgo/caslink`; it cannot log in interactively. The unit limits writable paths to Caslink's configuration, data, cache, logs, runtime state, backups, and installed binary.

OpenRC writes `/etc/init.d/caslink`; SysVinit writes the same path and registers it with the detected runlevel tool. Runit writes `/etc/sv/caslink/` and enables it through `/var/service/caslink`. Control an installed service with `caslink --service start`, `caslink --service stop`, `caslink --service restart`, or `caslink --service reload`.

s6 writes `/etc/s6/sv/caslink/` and enables it in the running `s6-svscan` directory (usually `/run/service`). FreeBSD writes `/usr/local/etc/rc.d/caslink`; its `daemon(8)` supervisor restarts the foreground server after an update-stage exit.

On Windows, a system install registers an auto-start service under the `NT SERVICE\caslink` virtual service account. The service does not replace its binary automatically; run `caslink --update yes` from an elevated prompt to install an update and let the command verify readiness or roll back through the Service Control Manager. The elevated updater records rollback audit events and leaves a one-time marker for the restored service to deliver the failure notification. A non-root install uses a per-user Task Scheduler task instead.

## Building from Source

Requires Docker; no local Go toolchain needed.

```bash
git clone https://github.com/webappsgo/caslink
cd caslink
make build           # debug binaries for all 8 platforms → ${PROJECT_TMP_DIR}/go/bin/
make release         # optimized release binaries → ${PROJECT_TMP_DIR}/go/release/
```

## First-Run Setup Wizard

On the very first start (before any admin account exists), requests to `/` and `/server/{admin_path}/` redirect to `/server/{admin_path}/setup`. The one-time setup token is displayed once on an interactive terminal; it is never written to logs or files. If startup had no interactive terminal, root can rotate the pending token with `caslink --maintenance setup-token` from an interactive terminal. Rotation immediately invalidates the old token and displays the replacement once; the command refuses after setup completes. Enter the token in the wizard to verify access. The no-JavaScript wizard submits each step to its matching `/server/{admin_path}/setup/...` action and renders the next step in the same response. Later forms carry the setup token in a hidden field and include CSRF protection; the initial token-entry form is the documented exception. The six steps are:

1. **Primary administrator** — choose the username and email. The default username is `steward`; the wizard generates a secure password that you can copy, or you can replace it with a custom password and confirm it. Passwords are stored as Argon2id hashes.
2. **API token** — create and copy the administrator's API token. It is displayed once and cannot be recovered later.
3. **Server configuration** — set the application name, optional public origin, and operating mode. The process timezone is displayed read-only and comes from `TZ` (default `America/New_York`); configure it in the service or container environment. An empty public origin follows `DOMAIN`.
4. **Security** — optionally set a backup-encryption password and enable TOTP for the primary administrator. TOTP enrollment requires a valid six-digit code and acknowledgment that the one-time recovery keys were saved.
5. **Optional services** — review HTTPS and certificate settings, and choose whether to enable regular-user accounts. Let's Encrypt requires a valid contact email and supported challenge; DNS-01 credentials are entered later on the Server Admin SSL page and stored encrypted. Manual certificates are checked before they are saved. Enabling HTTPS requires a server restart to take effect.
6. **Complete** — save the configuration, consume the setup token, create the administrator's browser session, and open the admin panel.

Every step is a server-rendered form and works without JavaScript. Browser JavaScript enhances the same ordered setup API flow. Text browsers receive a no-JavaScript page automatically; other browsers can use the **No JavaScript setup** link. First-run setup is unavailable after completion; the root-only recovery command remains available for its documented recovery scopes.

## Primary-admin recovery

On an installed server, root runs `caslink --maintenance setup` in an interactive terminal, selects `credentials` or `mfa`, and types the displayed confirmation phrase. `credentials` issues a one-time setup token; the primary admin enters it at `/server/{admin_path}/setup`, chooses a new password, and receives a replacement `profile` API token once. The existing account identity and MFA settings remain. The separate `mfa` scope removes only the primary admin's TOTP, passkeys, and recovery keys; it does not change the password or API tokens. A restored installation uses the same setup page to verify the primary admin while keeping the restored credentials. Additional admins and regular users remain able to sign in.

The setup token is disclosed only on an interactive terminal. If the command ran without one, root can use `caslink --maintenance setup-token` from an interactive terminal to replace and display the pending token. A recovery token remains valid across restarts until recovery finishes; rotating it immediately invalidates its previous value. Cluster deployments store recovery state in shared cluster storage.

## Installable web app

Caslink serves its install manifest at `https://caslink.casapps.us/manifest.json` and its service worker at `https://caslink.casapps.us/sw.js`. Both URLs follow the configured `server.base_path`; when Caslink is mounted under a path prefix, the manifest, worker, and worker scope use that prefix. Browsers require HTTPS for service-worker installation, except on loopback development hosts such as `localhost`. The service worker caches versioned static assets and cookie-free public information pages for offline reading; it does not cache authenticated pages or queue form submissions. When a new worker is ready, use the update prompt to activate it. On iOS, use Safari's Share menu and choose **Add to Home Screen**.
