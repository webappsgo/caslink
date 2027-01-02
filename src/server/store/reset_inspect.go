package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/paths"
)

type ResetDatabaseState struct {
	Exists               bool
	HasApplicationTables bool
	SpecVersion          string
	Promotion            string
}

type ResetDatabaseUnavailableError struct {
	err error
}

func (e *ResetDatabaseUnavailableError) Error() string { return e.err.Error() }
func (e *ResetDatabaseUnavailableError) Unwrap() error { return e.err }

var resetApplicationTables = map[string]struct{}{
	"account_auth_failures": {}, "account_auth_lockouts": {}, "admin_notifications": {},
	"admin_preferences": {}, "admin_security_pubkeys": {}, "admin_sessions": {}, "admins": {},
	"agent_instructions": {}, "agent_metrics": {}, "agents": {}, "api_tokens": {},
	"app_secret_revocations": {}, "app_secrets": {}, "audit_log": {}, "backups": {},
	"billing_accounts": {}, "billing_audit_log": {}, "billing_credit_notes": {}, "billing_events": {},
	"billing_invoice_items": {}, "billing_invoices": {}, "billing_notification_events": {}, "billing_payment_attempts": {},
	"billing_payment_method_setups": {}, "billing_payment_methods": {}, "billing_plans": {}, "billing_providers": {},
	"billing_refunds": {}, "billing_sequences": {}, "billing_settings": {}, "billing_subscriptions": {},
	"billing_tax_provider_credentials": {}, "billing_tax_rates": {}, "billing_tax_records": {},
	"billing_usage_meters": {}, "billing_usage_records": {}, "billing_usage_snapshots": {}, "billing_webhook_events": {},
	"breach_notifications": {}, "cache_meta": {}, "captcha_challenges": {}, "click_daily_stats": {},
	"clicks": {}, "cluster_locks": {}, "compliance_breach_events": {}, "compliance_breaches": {},
	"compliance_reports": {}, "config": {}, "config_meta": {}, "custom_domain_audit": {},
	"custom_domains": {}, "delivery_views": {}, "email_verifications": {}, "federation_cursors": {},
	"federation_nonces": {}, "federation_peers": {}, "federation_publications": {}, "federation_rate_limits": {},
	"federation_received": {}, "federation_tombstone_outbox": {}, "health_request_buckets": {},
	"health_request_totals": {}, "invites": {}, "learned_origins": {}, "mirror_journal": {}, "nodes": {}, "org_audit_exports": {}, "org_audit_log": {}, "org_audit_retention": {}, "org_members": {},
	"org_preferences": {}, "organizations": {}, "orgs": {}, "outbox": {}, "owners": {}, "partial_sessions": {},
	"passkeys": {}, "password_history": {}, "password_resets": {}, "privacy_cleanup_outbox": {},
	"privacy_requests": {}, "privacy_subjects": {}, "qr_codes": {}, "rate_limits": {},
	"reauth_proofs": {}, "recovery_acknowledgements": {}, "recovery_keys": {}, "replica_acks": {},
	"replication_applied": {}, "replication_sequence": {}, "reports": {}, "revoked_tokens": {},
	"scheduler_history": {}, "scheduler_tasks": {}, "security_ip_auth_failures": {}, "security_pgp_key_metadata": {},
	"security_ip_blocks": {}, "security_pgp_export_limits": {}, "security_pgp_key": {},
	"security_reports": {}, "security_thanks": {}, "security_allowlist": {}, "server_config": {}, "server_roles": {},
	"server_state": {}, "setup_progress": {}, "ssl_renewal_state": {}, "tokens": {},
	"totp_secrets": {}, "trusted_devices": {}, "update_check_state": {}, "uploads": {},
	"urls": {}, "user_activations": {}, "user_activity": {}, "user_api_daily_counts": {}, "login_failures": {},
	"account_locks": {}, "push_subscriptions": {},
	"user_consents": {}, "user_notifications": {}, "user_preferences": {},
	"user_reauthentication_proofs": {}, "user_sessions": {}, "users": {},
	"webauthn_challenges": {}, "webauthn_users": {}, "webhook_deliveries": {}, "srv_cluster_join_tokens": {}, "srv_cluster_state": {},
	"srv_config_meta": {}, "srv_nodes": {}, "srv_secrets": {},
}

var resetApplicationTableOrder = []string{
	"billing_payment_method_setups", "billing_payment_methods", "billing_payment_attempts", "billing_refunds",
	"billing_invoice_items", "billing_credit_notes", "billing_tax_records", "billing_webhook_events",
	"billing_notification_events", "billing_usage_records", "billing_usage_snapshots", "billing_events",
	"billing_subscriptions", "billing_invoices", "billing_accounts", "billing_plans", "billing_providers",
	"billing_tax_provider_credentials", "billing_tax_rates", "billing_usage_meters", "billing_sequences",
	"billing_settings", "billing_audit_log",
	"federation_tombstone_outbox", "federation_rate_limits", "federation_nonces", "federation_cursors",
	"federation_received", "federation_publications", "federation_peers", "webhook_deliveries",
	"admin_notifications", "admin_preferences", "admin_security_pubkeys", "admin_sessions",
	"account_auth_failures", "account_auth_lockouts", "user_notifications", "user_preferences",
	"user_consents", "user_sessions", "user_activations", "user_reauthentication_proofs",
	"webauthn_challenges", "webauthn_users", "recovery_acknowledgements", "recovery_keys",
	"trusted_devices", "partial_sessions", "reauth_proofs", "passkeys", "totp_secrets",
	"password_history", "password_resets", "email_verifications", "tokens", "privacy_requests",
	"privacy_subjects", "privacy_cleanup_outbox", "custom_domain_audit", "custom_domains", "invites",
	"org_audit_exports", "org_audit_retention",
	"clicks", "click_daily_stats", "qr_codes", "urls", "org_members", "org_preferences",
	"organizations", "org_audit_log", "user_api_daily_counts", "user_activity", "users", "admins",
	"login_failures", "account_locks", "push_subscriptions", "orgs", "breach_notifications",
	"compliance_breach_events", "compliance_reports", "compliance_breaches",
	"app_secret_revocations", "app_secrets", "audit_log", "security_ip_auth_failures", "security_ip_blocks",
	"security_pgp_export_limits", "security_pgp_key", "security_pgp_key_metadata", "security_reports", "security_thanks",
	"health_request_buckets", "health_request_totals", "api_tokens", "owners", "agents", "agent_metrics", "agent_instructions",
	"captcha_challenges", "delivery_views", "learned_origins", "update_check_state", "uploads",
	"backups", "mirror_journal", "scheduler_history", "scheduler_tasks", "security_allowlist", "server_config", "server_roles", "config",
	"config_meta", "ssl_renewal_state", "setup_progress", "rate_limits", "revoked_tokens",
	"reports", "cache_meta", "cluster_locks", "nodes", "outbox", "replica_acks",
	"replication_applied", "replication_sequence", "srv_cluster_join_tokens", "srv_cluster_state",
	"srv_config_meta", "srv_nodes", "srv_secrets", "server_state",
}

func ResetApplicationDatabase(ctx context.Context, cfg config.DatabaseConfig, cacheCfg config.CacheConfig, configDir, dataDir string) error {
	return ResetApplicationDatabases(ctx, []config.DatabaseConfig{cfg}, cacheCfg, configDir, dataDir)
}

func ResetApplicationDatabases(ctx context.Context, configs []config.DatabaseConfig, cacheCfg config.CacheConfig, configDir, dataDir string) error {
	if ctx == nil {
		return errors.New("database reset requires a context")
	}
	if len(configs) == 0 {
		return errors.New("database reset requires at least one target")
	}
	stores := make([]*Store, 0, len(configs))
	for _, cfg := range configs {
		driver, host, port, name, username, password, sslMode, connectionURL, err := resolveRuntimeDatabase(cfg)
		if err != nil {
			closeResetStores(stores)
			return err
		}
		var st *Store
		if driver == "libsql" || driver == "turso" {
			st, err = openLibSQLStoreMode(connectionURL, cfg.Token, false)
		} else {
			st, err = openStoreWithDBDirMode(driver, host, port, name, username, password, sslMode, dataDir, paths.GetDatabaseDir(dataDir), false)
		}
		if err != nil {
			closeResetStores(stores)
			return fmt.Errorf("open database for reset: %w", err)
		}
		stores = append(stores, st)
	}
	defer closeResetStores(stores)
	if (cacheCfg.Type == "valkey" || cacheCfg.Type == "redis") && stores[0].driver != "sqlite" {
		cache, cacheErr := openCache(cacheCfg, configDir)
		if cacheErr != nil {
			return fmt.Errorf("open cluster cache for reset lock: %w", cacheErr)
		}
		stores[0].Cache, stores[0].cacheType = cache, cacheCfg.Type
	}
	reset := func(resetCtx context.Context) error {
		states := make([]ResetDatabaseState, len(stores))
		for index, st := range stores {
			state, inspectErr := inspectResetSQLDatabase(resetCtx, st.serverWriteDB, st.driver, st.driver != "sqlite" && st.driver != "sqlite2" && st.driver != "sqlite3")
			if inspectErr != nil {
				return inspectErr
			}
			states[index] = state
		}
		stale := false
		for _, state := range states {
			if state.HasApplicationTables && resetVersionIsStale(state.SpecVersion) {
				stale = true
			}
		}
		if !stale {
			return nil
		}
		return dropResetApplicationTablesAcrossDatabases(resetCtx, stores, states, dropResetApplicationTable)
	}
	if stores[0].ClusterEnabled() {
		return stores[0].WithClusterInitializationLock(ctx, reset)
	}
	return reset(ctx)
}

func closeResetStores(stores []*Store) {
	for _, st := range stores {
		_ = st.Close()
	}
}

func dropResetApplicationTablesAcrossDatabases(
	ctx context.Context,
	stores []*Store,
	states []ResetDatabaseState,
	dropTable func(context.Context, *Store, string) error,
) error {
	if len(stores) != len(states) {
		return errors.New("reset database state count does not match target count")
	}
	stale := make([]int, 0, len(states))
	for index, state := range states {
		if state.HasApplicationTables && resetVersionIsStale(state.SpecVersion) {
			stale = append(stale, index)
		}
	}
	if len(stale) == 0 {
		return nil
	}
	if dropTable == nil {
		return errors.New("reset table drop function is required")
	}
	for index, state := range states {
		if !state.HasApplicationTables {
			continue
		}
		for _, table := range resetApplicationTableOrder {
			if table == "server_state" {
				continue
			}
			if err := dropTable(ctx, stores[index], table); err != nil {
				return err
			}
		}
	}
	for index, state := range states {
		if state.HasApplicationTables && !resetVersionIsStale(state.SpecVersion) {
			if err := dropTable(ctx, stores[index], "server_state"); err != nil {
				return err
			}
		}
	}
	for _, index := range stale {
		if index == stale[len(stale)-1] {
			continue
		}
		if err := dropTable(ctx, stores[index], "server_state"); err != nil {
			return err
		}
	}
	return dropTable(ctx, stores[stale[len(stale)-1]], "server_state")
}

func dropResetApplicationTable(ctx context.Context, st *Store, table string) error {
	if _, exists := resetApplicationTables[table]; !exists {
		return fmt.Errorf("reset table registry is inconsistent at %q", table)
	}
	tableNames := []string{table}
	if st.usesRemoteClusterDatabase() && !strings.HasPrefix(table, "srv_") && !strings.HasPrefix(table, "usr_") {
		tableNames = []string{"srv_" + table, "usr_" + table, table}
	}
	for _, tableName := range tableNames {
		for _, db := range []*sql.DB{st.serverWriteDB, st.usersWriteDB} {
			if db == nil {
				continue
			}
			queryCtx, cancel := context.WithTimeout(ctx, queryTimeout)
			_, execErr := db.ExecContext(queryCtx, "DROP TABLE IF EXISTS "+tableName)
			cancel()
			if execErr != nil {
				return fmt.Errorf("drop application table %s: %w", tableName, execErr)
			}
		}
	}
	return nil
}

func resetVersionIsStale(version string) bool {
	if len(version) != 12 {
		return true
	}
	for _, digit := range version {
		if digit < '0' || digit > '9' {
			return true
		}
	}
	return version < config.ResetCutoffVersion()
}

func InspectResetDatabase(ctx context.Context, cfg config.DatabaseConfig, dataDir string) (state ResetDatabaseState, err error) {
	if ctx == nil {
		return ResetDatabaseState{}, errors.New("reset database inspection requires a context")
	}
	driver, host, port, name, username, password, sslMode, connectionURL, err := resolveRuntimeDatabase(cfg)
	if err != nil {
		return ResetDatabaseState{}, err
	}
	if driver == "sqlite" || driver == "sqlite2" || driver == "sqlite3" || driver == "" {
		path := strings.TrimSpace(host)
		if path == "" {
			path = filepath.Join(paths.GetDatabaseDir(dataDir), "server.db")
		}
		if !filepath.IsAbs(path) {
			path = filepath.Join(paths.GetDatabaseDir(dataDir), path)
		}
		resolved, err := paths.ResolveRegularFile(path)
		if err != nil {
			return ResetDatabaseState{}, fmt.Errorf("resolve reset database: %w", err)
		}
		info, err := os.Lstat(resolved)
		if errors.Is(err, os.ErrNotExist) {
			return ResetDatabaseState{}, nil
		}
		if err != nil {
			return ResetDatabaseState{}, fmt.Errorf("inspect reset database: %w", err)
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return ResetDatabaseState{}, fmt.Errorf("reset database path %s is not a regular file", resolved)
		}
		uri := (&url.URL{Scheme: "file", Path: filepath.ToSlash(resolved)}).String() + "?mode=ro&_pragma=query_only(1)"
		db, err := openSQLDB("sqlite", uri, nil)
		if err != nil {
			return ResetDatabaseState{}, fmt.Errorf("open reset database read-only: %w", err)
		}
		defer func() {
			if closeErr := db.Close(); closeErr != nil && err == nil {
				err = fmt.Errorf("close reset database: %w", closeErr)
			}
		}()
		return inspectResetSQLDatabase(ctx, db, "sqlite", false)
	}
	var db *sql.DB
	if driver == "libsql" || driver == "turso" {
		db, err = openLibSQLRole(connectionURL, cfg.Token, "server", nil)
	} else {
		db, err = openDBRole(driver, host, port, name, username, password, sslMode, "", "server")
	}
	if err != nil {
		return ResetDatabaseState{}, fmt.Errorf("open reset database: %w", err)
	}
	defer func() {
		if closeErr := db.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close reset database: %w", closeErr)
		}
	}()
	if err := pingResetDatabase(ctx, db); err != nil {
		return ResetDatabaseState{}, err
	}
	return inspectResetSQLDatabase(ctx, db, driver, true)
}

func pingResetDatabase(ctx context.Context, db *sql.DB) error {
	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		return &ResetDatabaseUnavailableError{err: fmt.Errorf("connect to reset database: %w", err)}
	}
	return nil
}

func inspectResetSQLDatabase(ctx context.Context, db *sql.DB, driver string, remote bool) (state ResetDatabaseState, err error) {
	state = ResetDatabaseState{Exists: true}
	var query string
	switch strings.ToLower(driver) {
	case "sqlite", "sqlite2", "sqlite3", "":
		query = `SELECT name FROM sqlite_master WHERE type='table'`
	case "postgres", "postgresql", "libsql", "turso":
		query = `SELECT table_name FROM information_schema.tables WHERE table_schema=current_schema() AND table_type='BASE TABLE'`
	case "mysql", "mariadb":
		query = `SELECT table_name FROM information_schema.tables WHERE table_schema=DATABASE() AND table_type='BASE TABLE'`
	case "sqlserver", "mssql":
		query = `SELECT name FROM sys.tables`
	default:
		return ResetDatabaseState{}, fmt.Errorf("unsupported reset database driver %q", driver)
	}
	queryCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	rows, err := db.QueryContext(queryCtx, query)
	if err != nil {
		return ResetDatabaseState{}, fmt.Errorf("list reset database tables: %w", err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close reset database table list: %w", closeErr)
		}
	}()
	hasServerState := false
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return ResetDatabaseState{}, fmt.Errorf("read reset database table: %w", err)
		}
		logical := strings.TrimPrefix(name, "srv_")
		logical = strings.TrimPrefix(logical, "usr_")
		if _, ok := resetApplicationTables[logical]; ok || (remote && (strings.HasPrefix(name, "srv_") || strings.HasPrefix(name, "usr_"))) {
			state.HasApplicationTables = true
		}
		if logical == "server_state" && (name == "server_state" || strings.HasPrefix(name, "srv_server_state")) {
			hasServerState = true
		}
	}
	if err := rows.Err(); err != nil {
		return ResetDatabaseState{}, fmt.Errorf("read reset database table list: %w", err)
	}
	if hasServerState {
		stateTable := "server_state"
		if remote {
			stateTable = "srv_server_state"
		}
		stateRows, err := db.QueryContext(queryCtx, "SELECT key,value FROM "+stateTable+" WHERE key IN ('server.spec_version','db.promotion')")
		if err != nil {
			return ResetDatabaseState{}, fmt.Errorf("read reset database state: %w", err)
		}
		defer func() {
			if closeErr := stateRows.Close(); closeErr != nil && err == nil {
				err = fmt.Errorf("close reset database state rows: %w", closeErr)
			}
		}()
		for stateRows.Next() {
			var key, value string
			if err := stateRows.Scan(&key, &value); err != nil {
				return ResetDatabaseState{}, fmt.Errorf("read reset database state value: %w", err)
			}
			switch key {
			case "server.spec_version":
				state.SpecVersion = strings.TrimSpace(value)
			case "db.promotion":
				state.Promotion = strings.TrimSpace(value)
			}
		}
		if err := stateRows.Err(); err != nil {
			return ResetDatabaseState{}, fmt.Errorf("read reset database state rows: %w", err)
		}
	}
	return state, nil
}
