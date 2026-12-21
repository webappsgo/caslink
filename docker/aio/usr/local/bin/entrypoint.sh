#!/usr/bin/env bash
# @@License : MIT
set -e

# =============================================================================
# AIO Container Entrypoint Script
# Handles PostgreSQL initialization, then launches supervisord which manages
# all services: postgresql + valkey + tor (optional) + app
# =============================================================================

APP_NAME="caslink"

# Set timezone
if [ -n "$TZ" ]; then
    ln -snf "/usr/share/zoneinfo/$TZ" /etc/localtime
    echo "$TZ" > /etc/timezone
fi

log() {
    echo "[entrypoint] $(date '+%Y-%m-%d %H:%M:%S') $*"
}

log_error() {
    echo "[entrypoint] $(date '+%Y-%m-%d %H:%M:%S') ERROR: $*" >&2
}

# -----------------------------------------------------------------------------
# Setup directories for external services (PostgreSQL, Valkey)
# NOTE: App directories (config, data, sqlite, logs) are created by server binary
# External services need special ownership that binary cannot set
# -----------------------------------------------------------------------------
setup_directories() {
    log "Setting up service directories..."
    if ! getent group caslink >/dev/null; then
        groupadd --system caslink
    fi
    mkdir -p \
        /data/db/postgres \
        /data/db/valkey \
        /data/log/postgres \
        /run/postgresql \
        /run/valkey

    chown -R postgres:postgres /data/db/postgres /data/log/postgres /run/postgresql
    chmod 700 /data/db/postgres
    chmod 755 /run/valkey
}

# -----------------------------------------------------------------------------
# Initialize PostgreSQL or migrate credentials for an existing volume
# -----------------------------------------------------------------------------
init_postgres() {
	local pg_bindir db_user db_name db_pass password_file
	pg_bindir="$(pg_config --bindir)"
	db_user="${DB_USER:-caslink}"
	db_name="${DB_NAME:-caslink}"
	password_file=/data/db/postgres/app-password

	if [[ ! "$db_user" =~ ^[a-zA-Z_][a-zA-Z0-9_]{0,62}$ || ! "$db_name" =~ ^[a-zA-Z_][a-zA-Z0-9_]{0,62}$ ]]; then
		log_error "DB_USER and DB_NAME must be valid PostgreSQL identifiers"
		exit 1
	fi

    if [ -f /data/db/postgres/PG_VERSION ]; then
        log "PostgreSQL already initialized, skipping..."
	else
		if [ ! -x "$pg_bindir/initdb" ] || [ ! -x "$pg_bindir/pg_ctl" ] || [ ! -x "$pg_bindir/psql" ]; then
			log_error "PostgreSQL server tools were not found in $pg_bindir"
			exit 1
		fi

		log "Initializing PostgreSQL database..."
		su - postgres -c "\"$pg_bindir/initdb\" -D /data/db/postgres"

		# Copy optimized config
		cp /usr/share/caslink/postgres/postgresql.conf /data/db/postgres/postgresql.conf

		# Start PostgreSQL temporarily to create database and user
		su - postgres -c "\"$pg_bindir/pg_ctl\" -D /data/db/postgres -l /data/log/postgres/init.log start"

		# Wait for PostgreSQL to be ready
		local timeout=30
		while [ $timeout -gt 0 ]; do
			if su - postgres -c "\"$pg_bindir/pg_isready\" -q" 2>/dev/null; then
				break
			fi
			sleep 1
			((timeout--))
		done

		if [ $timeout -eq 0 ]; then
			log_error "PostgreSQL did not start in time during init"
			exit 1
		fi

		db_pass="${DB_PASSWORD:-$(openssl rand -hex 24)}"
		export DB_USER="$db_user" DB_NAME="$db_name" DB_PASSWORD="$db_pass"

		# Create the role and database using psql variables so values stay out of SQL text.
		su -m postgres -c "\"$pg_bindir/psql\" --set=ON_ERROR_STOP=1" <<'SQL'
\getenv db_user DB_USER
\getenv db_name DB_NAME
\getenv db_password DB_PASSWORD
CREATE USER :"db_user" WITH PASSWORD :'db_password';
CREATE DATABASE :"db_name" OWNER :"db_user";
GRANT ALL PRIVILEGES ON DATABASE :"db_name" TO :"db_user";
SQL

		# Require password authentication for local clients after bootstrap.
		sed -i 's/^local[[:space:]]\+all[[:space:]]\+all[[:space:]]\+.*/local   all   all   scram-sha-256/' /data/db/postgres/pg_hba.conf

		# Stop PostgreSQL (supervisor will restart it)
		su - postgres -c "\"$pg_bindir/pg_ctl\" -D /data/db/postgres stop"

		(umask 077; printf '%s' "$db_pass" > "$password_file")
		chown root:root "$password_file"
		chmod 600 "$password_file"
		log "PostgreSQL initialization complete"
	fi

	if [ ! -f "$password_file" ]; then
		log "Migrating an existing PostgreSQL volume: updating the local app role credential; database contents are preserved"
		db_pass="${DB_PASSWORD:-$(openssl rand -hex 24)}"
		sed -i 's/^local[[:space:]]\+all[[:space:]]\+all[[:space:]]\+.*/local   all   all   peer/' /data/db/postgres/pg_hba.conf
		su - postgres -c "\"$pg_bindir/pg_ctl\" -D /data/db/postgres -l /data/log/postgres/init.log start"
		local timeout=30
		while [ "$timeout" -gt 0 ]; do
			if su - postgres -c "\"$pg_bindir/pg_isready\" -q" 2>/dev/null; then
				break
			fi
			sleep 1
			timeout=$((timeout - 1))
		done
		if [ "$timeout" -eq 0 ]; then
			log_error "PostgreSQL did not start in time during credential migration"
			exit 1
		fi

		export DB_USER="$db_user" DB_NAME="$db_name" DB_PASSWORD="$db_pass"
		su -m postgres -c "\"$pg_bindir/psql\" --set=ON_ERROR_STOP=1" <<'SQL'
\getenv db_user DB_USER
\getenv db_name DB_NAME
\getenv db_password DB_PASSWORD
SELECT format('CREATE ROLE %I', :'db_user')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'db_user')
\gexec
ALTER ROLE :"db_user" WITH LOGIN PASSWORD :'db_password';
SELECT format('CREATE DATABASE %I OWNER %I', :'db_name', :'db_user')
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'db_name')
\gexec
GRANT ALL PRIVILEGES ON DATABASE :"db_name" TO :"db_user";
SQL
		sed -i 's/^local[[:space:]]\+all[[:space:]]\+all[[:space:]]\+.*/local   all   all   scram-sha-256/' /data/db/postgres/pg_hba.conf
		su - postgres -c "\"$pg_bindir/pg_ctl\" -D /data/db/postgres stop"
		(umask 077; printf '%s' "$db_pass" > "$password_file")
		chown root:root "$password_file"
		chmod 600 "$password_file"
	fi
	DB_PASSWORD="$(cat "$password_file")"
	export DB_TYPE=postgres DB_HOST=unix:///run/postgresql DB_NAME="$db_name" DB_USER="$db_user" DB_PASSWORD
}

# -----------------------------------------------------------------------------
# Main
# -----------------------------------------------------------------------------
log "Container starting (AIO mode)..."
log "MODE: ${MODE:-production}"
log "DEBUG: ${DEBUG:-false}"
log "TZ: ${TZ:-America/New_York}"
log "PORT: ${PORT:-80}"
setup_directories
init_postgres

log "Starting supervisord (manages PostgreSQL, Valkey, and ${APP_NAME})..."
/usr/bin/supervisord -c /etc/supervisor/supervisord.conf &
supervisor_pid=$!
trap 'kill -TERM "$supervisor_pid" 2>/dev/null || true; wait "$supervisor_pid" || true' INT TERM

service_timeout=60
while [ "$service_timeout" -gt 0 ]; do
    if pg_isready -h /run/postgresql -U "$DB_USER" -d "$DB_NAME" -q &&
        [ "$(valkey-cli -s /run/valkey/valkey.sock ping 2>/dev/null || true)" = "PONG" ]; then
        break
    fi
    sleep 1
    service_timeout=$((service_timeout - 1))
done

if [ "$service_timeout" -eq 0 ]; then
    log_error "PostgreSQL and Valkey did not become ready in time"
    exit 1
fi

if ! supervisorctl start app; then
    log_error "Caslink failed to start under supervisord"
    exit 1
fi

wait "$supervisor_pid"
