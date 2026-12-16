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
# Initialize PostgreSQL (first-run only)
# -----------------------------------------------------------------------------
init_postgres() {
    if [ -f /data/db/postgres/PG_VERSION ]; then
        log "PostgreSQL already initialized, skipping..."
        return 0
    fi

    local pg_bindir
    pg_bindir="$(pg_config --bindir)"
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

    # Create application database and user
    local db_user="${DB_USER:-caslink}"
    local db_name="${DB_NAME:-caslink}"
    local db_pass="${DB_PASSWORD:-$(openssl rand -hex 24)}"

    if [[ ! "$db_user" =~ ^[a-zA-Z_][a-zA-Z0-9_]{0,62}$ || ! "$db_name" =~ ^[a-zA-Z_][a-zA-Z0-9_]{0,62}$ ]]; then
        log_error "DB_USER and DB_NAME must be valid PostgreSQL identifiers"
        exit 1
    fi

    su - postgres -c "\"$pg_bindir/psql\" -c \"CREATE USER ${db_user} WITH PASSWORD '${db_pass}';\""
    su - postgres -c "\"$pg_bindir/psql\" -c \"CREATE DATABASE ${db_name} OWNER ${db_user};\""
    su - postgres -c "\"$pg_bindir/psql\" -c \"GRANT ALL PRIVILEGES ON DATABASE ${db_name} TO ${db_user};\""

    # Stop PostgreSQL (supervisor will restart it)
    su - postgres -c "\"$pg_bindir/pg_ctl\" -D /data/db/postgres stop"

    log "PostgreSQL initialization complete"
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
exec /usr/bin/supervisord -c /etc/supervisor/supervisord.conf
