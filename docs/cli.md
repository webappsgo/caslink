# CLI Reference

`caslink-cli` is the companion client for server access from terminals and scripts. Run it without a command in an interactive terminal to open the TUI. With no terminal, it prints help. The client discovers the API version and update metadata through `/api/autodiscover`, refreshes cluster URLs from the authenticated versioned health endpoint, and can fail over to configured cluster members.

## Install

Download the `caslink-cli` release for your operating system and architecture from [GitHub Releases](https://github.com/webappsgo/caslink/releases). The server can also distribute client binaries when the operator provisions the configured binary directory.

## Global options

| Option | Purpose |
|---|---|
| `--server URL` | Select a server; overrides the saved config |
| `--config NAME` | Load a named config profile (for example `dev` uses `dev.yml`) or an explicit config path |
| `--token TOKEN` | Supply a bearer token |
| `--token-file FILE` | Read a bearer token from a file |
| `--output table\|json\|csv` | Select output format |
| `--user NAME` | Select user or organization context (`@NAME` for user, `+NAME` for org) |
| `--prompt` | Prompt for a fresh API token during login, without reusing cached credentials |
| `--debug` | Print diagnostic request information |
| `--color auto\|yes\|no` | Control ANSI output. Output must be a TTY; `no` always disables color, while `yes` overrides `NO_COLOR` and `TERM=dumb` for ANSI only |
| `--lang CODE` | Select client language |
| `--shell completions [SHELL]` | Print completions for bash, zsh, fish, sh, dash, ksh, PowerShell (`powershell` or `pwsh`); auto-detects from `$SHELL` when omitted |
| `--shell init [SHELL]` | Print a shell-specific command that loads the generated completions |
| `--update check\|yes` | Check for or apply a client update published by the connected server |
| `-h`, `--help` | Print help |
| `-v`, `--version` | Print version information |

The default server and display preferences are read from `cli.yml`. `CASLINK_SERVER_PRIMARY` provides the primary server URL unless `--server` is supplied; it is not saved automatically. `output.color` accepts `auto`, `yes`, or `no`; `output.emoji` is an optional boolean. Both require a TTY. Explicit client preferences can override `NO_COLOR`, but `TERM=dumb` blocks configured colors and emojis. `CASLINK_OUTPUT_COLOR` accepts `auto`, `yes`, or `no`, and `CASLINK_OUTPUT_EMOJI` accepts a boolean; these environment preferences override `cli.yml`, while `--color` overrides only color and is the only way to force ANSI color on a dumb terminal. The flag never enables emojis, TUI control sequences, or colors for piped output. Tokens are selected in this order: `--token`, `--token-file`, `CASLINK_TOKEN`, `auth.token` in the selected config, then the standalone token file.
`--config dev` loads the `dev.yml` profile under the client config directory;
an absolute or home-relative path selects an explicit profile file. Updates and
setup changes are saved back to the selected profile.

The CLI follows the release channel published by the connected server through
`/api/autodiscover`; it has no client-side channel override.
When a server is configured, each invocation checks for an update. Interactive
runs ask before installing; non-interactive runs install silently only when
`update.auto` is true. `--update check` reports availability, and
`--update yes` installs without prompting. The client validates that its
version, the published release, and `cli_min_version` use the same channel
format; invalid or cross-channel version metadata is rejected. Before
downloading, it checks the published SHA-256 and refuses requests when it is
below the server's `cli_min_version`.

## Commands

| Command | Purpose |
|---|---|
| `login` | Validate a supplied or prompted API token, save it, and refresh cluster data from the health endpoint |
| `logout` | Clear the saved token |
| `list` | List links visible to the token |
| `create <url> [--code CODE]` | Create a short link, optionally with a custom code |
| `get <code>` | Read link details |
| `delete <code>` | Delete a link |
| `qr <code>` | Display the link's QR code |
| `stats <code>` | Read link analytics |
| `version` | Print client version information |

Commands that manage a user's links require an appropriate bearer token. The server applies its normal ownership, organization-role, and link-policy checks.

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | Success |
| 1 | General error |
| 2 | Invalid command usage or unknown subcommand |
| 65 | Server rejected input as invalid |
| 66 | Resource not found |
| 69 | Server connection failed |
| 77 | Authentication or permission denied, including a revoked or expired token; log in again |
| 78 | Invalid or missing client configuration |

## Configuration and credentials

The client stores `cli.yml` and the optional standalone `token` file under the user config directory:

- Unix: `$XDG_CONFIG_HOME/webappsgo/caslink/`, or `~/.config/webappsgo/caslink/` when `XDG_CONFIG_HOME` is unset.
- Windows: `%APPDATA%\webappsgo\caslink\`.

Before a work command it creates and secures its user-scoped data, cache, and log
directories. On Unix these are `~/.local/share/webappsgo/caslink/`,
`~/.cache/webappsgo/caslink/`, and `~/.local/log/webappsgo/caslink/`; on
Windows they are under `%LOCALAPPDATA%\webappsgo\caslink\`. CLI output is
written to `cli.log` in the log directory.

Example `cli.yml`:

```yaml
server:
  url: https://caslink.casapps.us
  cluster: []
  api_version: v1
  admin_path: administration
  timeout: 30s
app:
  spec_version: "202701010841"
auth:
  token: ""
  token_file: ""
output:
  format: table
  quiet: false
  verbose: false
terminal:
  color: auto
  pager: auto
tui:
  enabled: true
  theme: dark
  mouse: true
  unicode: true
update:
  auto_install: false
display:
  mode: auto
logging:
  level: warn
  file: ""
  rotate: weekly,50MB
  retention: none
cache:
  response_expiry: 5m
  max_size: 100MB
debug: false
defaults:
  lang: auto
```

The client records its current spec version in `app.spec_version` on first
run. A stale client resets before commands that do work, deleting client
profiles and tokens, response-cache entries, and CLI logs. It then starts with
default settings and no saved server connection. Help, version, and shell
completion commands do not access or reset client state. The client reset has
no backup; configure it again.

The client refuses to use a config or standalone token file accessible to group or other users (or a Windows ACL that grants access to `Everyone`, `Users`, or `Authenticated Users`). Keep both credential files private; the CLI creates its config directory and file with restrictive permissions.

## Examples

```sh
caslink-cli --server https://caslink.casapps.us login
caslink-cli --output json list
caslink-cli create https://caslink.casapps.us/learn-more --code launch
caslink-cli stats example
caslink-cli --shell completions bash > caslink-cli-completion.bash
eval "$(caslink-cli --shell init bash)"
```
