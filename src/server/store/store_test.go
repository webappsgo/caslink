package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	_ "modernc.org/sqlite"

	"github.com/webappsgo/caslink/src/config"
)

// newSchemaTestStore opens a fresh in-memory SQLite DB per test and runs the
// full InitSchema against it, mirroring the pattern in
// src/graphql/resolvers_test.go but exercising store.go's own schema
// creation instead of a hand-duplicated subset.
func newSchemaTestStore(t *testing.T) *Store {
	t.Helper()

	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared&_fk=1", t.Name())
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("failed to open in-memory DB: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})

	st := NewTestStore(db)
	st.premigrationBackupDir = t.TempDir()
	if err := st.InitSchema(); err != nil {
		t.Fatalf("InitSchema failed: %v", err)
	}
	return st
}

func TestPremigrationSQLiteSnapshotIsPrivateAndVerified(t *testing.T) {
	st := newSchemaTestStore(t)
	if _, err := st.UsersDB.Exec(`CREATE TABLE snapshot_rows(id INTEGER PRIMARY KEY, value TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.Exec(`INSERT INTO snapshot_rows(value) VALUES ('one'),('two')`); err != nil {
		t.Fatal(err)
	}
	if err := st.takePremigrationSnapshot(context.Background(), st.usersWriteDB, UsersRole, "snapshot_rows"); err != nil {
		t.Fatalf("take SQLite snapshot: %v", err)
	}
	dir := filepath.Join(st.premigrationBackupDir, "premigration")
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("snapshot entries=%v error=%v; want one snapshot", entries, err)
	}
	name := entries[0].Name()
	if !premigrationFilePattern.MatchString(name) || !strings.HasPrefix(name, "users.db.") {
		t.Fatalf("snapshot name %q does not identify users.db and its UTC creation time", name)
	}
	info, err := entries[0].Info()
	if err != nil {
		t.Fatalf("stat snapshot: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("snapshot mode=%v; want 0600", info.Mode().Perm())
	}
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat snapshot directory: %v", err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("snapshot directory mode=%v; want 0700", dirInfo.Mode().Perm())
	}
	db, err := openSQLite(filepath.Join(dir, name))
	if err != nil {
		t.Fatalf("open verified snapshot: %v", err)
	}
	defer func() { _ = db.Close() }()
	var integrity string
	if err := db.QueryRow(`PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("snapshot integrity=%q error=%v; want ok", integrity, err)
	}
	count, err := tableRowCount(context.Background(), db, "snapshot_rows")
	if err != nil || count != 2 {
		t.Fatalf("snapshot rows=%d error=%v; want 2", count, err)
	}
	now := time.Now().UTC()
	staleName := "server.db." + premigrationStamp(now.Add(-8*24*time.Hour)) + ".db"
	if err := os.WriteFile(filepath.Join(dir, staleName), []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "unrelated.db"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	removed, err := st.CleanupPremigrationSnapshots(context.Background(), now)
	if err != nil || removed != 1 {
		t.Fatalf("local cleanup removed=%d error=%v; want one expired snapshot", removed, err)
	}
	if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
		t.Fatalf("fresh snapshot was removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "unrelated.db")); err != nil {
		t.Fatalf("unmatched file was removed: %v", err)
	}
}

func TestLibSQLPremigrationSnapshotAndRetention(t *testing.T) {
	db := newSchemaTestStore(t).usersWriteDB
	st := NewTestStore(db)
	st.driver = "libsql"
	if _, err := db.Exec(`CREATE TABLE snapshot_rows(id INTEGER PRIMARY KEY, value TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO snapshot_rows(value) VALUES ('one'),('two')`); err != nil {
		t.Fatal(err)
	}
	if err := st.takeLibSQLPremigrationSnapshot(context.Background(), db, "snapshot_rows"); err != nil {
		t.Fatalf("take libSQL snapshot: %v", err)
	}
	var snapshotName string
	if err := db.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'snapshot_rows_premigration_%'`).Scan(&snapshotName); err != nil {
		t.Fatalf("find timestamped snapshot: %v", err)
	}
	match := premigrationTablePattern.FindStringSubmatch(snapshotName)
	if len(match) != 3 || match[1] != "snapshot_rows" {
		t.Fatalf("snapshot name %q does not carry the required timestamp suffix", snapshotName)
	}
	var createdAt time.Time
	if createdAt, _ = time.Parse("20060102T150405Z", match[2]); createdAt.IsZero() {
		t.Fatalf("snapshot timestamp %q is invalid", match[2])
	}
	now := time.Now().UTC()
	oldName := "old_rows_premigration_" + premigrationStamp(now.Add(-8*24*time.Hour))
	if _, err := db.Exec(`CREATE TABLE ` + oldName + ` AS SELECT * FROM snapshot_rows`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE user_premigration_notatimestamp AS SELECT * FROM snapshot_rows`); err != nil {
		t.Fatal(err)
	}
	removed, err := st.CleanupPremigrationSnapshots(context.Background(), now)
	if err != nil || removed != 1 {
		t.Fatalf("cleanup removed=%d error=%v; want one expired timestamped table", removed, err)
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, oldName).Scan(&count); err != nil || count != 0 {
		t.Fatalf("expired snapshot count=%d error=%v; want 0", count, err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='user_premigration_notatimestamp'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("unmatched table count=%d error=%v; want 1", count, err)
	}
}

func TestSQLiteRoleHandlesSerializeWritersAndAllowReaders(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	ctx := context.Background()
	if err := st.Write(ctx, ServerRole, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `CREATE TABLE concurrency_probe (id INTEGER PRIMARY KEY, value INTEGER NOT NULL)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.serverReadDB.ExecContext(ctx, `INSERT INTO concurrency_probe(value) VALUES (1)`); err == nil {
		t.Fatal("read-only handle accepted a write")
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	errCh := make(chan error, 40)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				err := st.Write(ctx, ServerRole, func(tx *sql.Tx) error {
					_, err := tx.ExecContext(ctx, `INSERT INTO concurrency_probe(value) VALUES (1)`)
					return err
				})
				if err != nil {
					if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
						return
					}
					errCh <- err
					return
				}
			}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				var count int
				err := st.Read(ctx, ServerRole, func(q ReadQuerier) error {
					return q.QueryRowContext(ctx, `SELECT COUNT(*) FROM concurrency_probe`).Scan(&count)
				})
				if err != nil {
					if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
						return
					}
					errCh <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if strings.Contains(strings.ToLower(err.Error()), "locked") || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("SQLite concurrency operation failed: %v", err)
		}
		t.Fatalf("SQLite concurrency operation failed: %v", err)
	}
}

func TestWriteReturnsContextErrorForExpiredTransaction(t *testing.T) {
	st := newSchemaTestStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan struct{})
	release := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		result <- st.Write(ctx, ServerRole, func(*sql.Tx) error {
			close(entered)
			<-release
			return sql.ErrTxDone
		})
	}()
	<-entered
	cancel()
	close(release)
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("Write returned %v, want context.Canceled after its transaction expired", err)
	}
}

func TestClusterStateSchemaSupportsGlobalAndNodeScopedValues(t *testing.T) {
	st := newSchemaTestStore(t)
	if _, err := st.ServerDB.ExecContext(context.Background(), `CREATE TABLE srv_cluster_state (
		key TEXT NOT NULL,
		node_id TEXT NOT NULL DEFAULT '',
		value TEXT NOT NULL,
		updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY (key, node_id)
	)`); err != nil {
		t.Fatalf("create remote-only cluster-state fixture: %v", err)
	}
	ctx := context.Background()
	for _, row := range []struct {
		key, nodeID, value string
	}{
		{key: "cluster.id", value: `"cluster_test"`},
		{key: "tor.onion_address", nodeID: "node-a", value: `"a.onion"`},
		{key: "tor.onion_address", nodeID: "node-b", value: `"b.onion"`},
	} {
		if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO srv_cluster_state(key,node_id,value) VALUES(?,?,?)`, row.key, row.nodeID, row.value); err != nil {
			t.Fatalf("insert cluster state (%q,%q): %v", row.key, row.nodeID, err)
		}
	}
	var count int
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM srv_cluster_state WHERE key=?`, "tor.onion_address").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("node-scoped state rows = %d, want 2", count)
	}
	if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO srv_cluster_state(key,node_id,value) VALUES(?,?,?)`, "cluster.id", "", `"duplicate"`); err == nil {
		t.Fatal("cluster state accepted a duplicate global primary key")
	}
}

// TestNewTestStoreWiresBothDBsToSameConnection verifies NewTestStore uses
// the single supplied *sql.DB for both ServerDB and UsersDB, and normalizes
// the driver to "sqlite".
func TestNewTestStoreWiresBothDBsToSameConnection(t *testing.T) {
	db, err := sql.Open("sqlite", "file::memory:")
	if err != nil {
		t.Fatalf("open failed: %v", err)
	}
	defer func() { _ = db.Close() }()

	st := NewTestStore(db)
	if st.serverWriteDB != db || st.usersWriteDB != db || st.ServerDB == nil || st.UsersDB == nil {
		t.Fatalf("expected role handles to wrap the supplied *sql.DB")
	}
	if st.DBType() != "sqlite" {
		t.Fatalf("expected driver sqlite, got %q", st.DBType())
	}
}

func TestNewTestClusterStoreSetsSharedDatabaseAndCacheMetadata(t *testing.T) {
	db, err := sql.Open("sqlite", "file:cluster-enabled-test?mode=memory&cache=shared")
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	defer func() { _ = db.Close() }()

	cache := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	defer func() {
		if err := cache.Close(); err != nil {
			t.Errorf("close Redis test client: %v", err)
		}
	}()
	st := NewTestClusterStore(db, " PostgreSQL ", " Redis ", cache)
	if !st.ClusterEnabled() {
		t.Fatal("shared PostgreSQL/Redis test store should be cluster-enabled")
	}
	if st.DriverName() != "postgresql" || st.Cache != cache {
		t.Fatalf("cluster test store metadata = driver %q, cache %T", st.DriverName(), st.Cache)
	}
}

func TestClusterEnabledSupportsEveryRemoteDatabaseDriver(t *testing.T) {
	cache := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	defer func() {
		if err := cache.Close(); err != nil {
			t.Errorf("close Redis test client: %v", err)
		}
	}()
	for _, driver := range []string{"postgres", "postgresql", "mysql", "mariadb", "sqlserver", "mssql"} {
		store := &Store{driver: driver, cacheType: "redis", Cache: cache}
		if !store.ClusterEnabled() {
			t.Errorf("driver %q should support cluster mode", driver)
		}
	}
	if (&Store{driver: "sqlite", cacheType: "redis", Cache: cache}).ClusterEnabled() {
		t.Error("SQLite should remain standalone")
	}
}

// TestInitSchemaCreatesExpectedTables checks that every table InitSchema is
// responsible for actually exists after running it, catching regressions
// where a CREATE TABLE statement is silently dropped or misrouted between
// server.db and users.db.
func TestInitSchemaCreatesExpectedTables(t *testing.T) {
	st := newSchemaTestStore(t)

	serverTables := []string{
		"uploads",
		"config", "config_meta", "srv_config_meta", "srv_secrets", "admin_sessions", "rate_limits", "audit_log",
		"scheduler_tasks", "scheduler_history", "backups",
	}
	for _, table := range serverTables {
		if !tableExists(t, st.serverWriteDB, table) {
			t.Errorf("expected table %q to exist in server.db", table)
		}
	}

	usersTables := []string{
		"admins", "users", "urls", "clicks", "click_daily_stats", "qr_codes", "schema_migrations", "sessions", "tokens", "revoked_tokens", "api_tokens", "server_config",
		"organizations", "org_members", "custom_domains",
		"custom_domain_audit", "password_resets", "email_verifications", "user_activations",
		"user_consents", "user_data_requests", "privacy_requests", "privacy_cleanup_outbox", "privacy_schema_migrations", "privacy_subjects", "user_reauthentication_proofs",
		"password_history",
		"totp_secrets", "recovery_keys", "recovery_acknowledgements", "user_sessions",
		"passkeys", "webauthn_users", "webauthn_challenges", "reauth_proofs", "trusted_devices", "partial_sessions",
	}
	for _, table := range usersTables {
		if !tableExists(t, st.usersWriteDB, table) {
			t.Errorf("expected table %q to exist in users.db", table)
		}
	}
	for _, table := range []string{"passkey_credentials", "admin_passkey_credentials", "webauthn_sessions", "passkey_pending_acknowledgements", "totp_pending_acknowledgements"} {
		if tableExists(t, st.usersWriteDB, table) {
			t.Errorf("fresh schema must not create legacy MFA table %q", table)
		}
	}
}

func TestLegacyPasskeyMigrationPreservesOpaqueAccountID(t *testing.T) {
	st := newSchemaTestStore(t)
	if _, err := st.UsersDB.Exec(`ALTER TABLE users RENAME TO users_integer_key`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.Exec(`CREATE TABLE users(id TEXT PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.Exec(`INSERT INTO users(id) VALUES('usr_opaque_01')`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.Exec(`CREATE TABLE passkey_credentials (
		id TEXT PRIMARY KEY,user_id TEXT NOT NULL,credential_id TEXT NOT NULL,
		public_key BLOB NOT NULL,sign_count INTEGER NOT NULL DEFAULT 0,
		name TEXT NOT NULL DEFAULT '',aaguid TEXT,created_at TEXT NOT NULL DEFAULT '',last_used TEXT
	)`); err != nil {
		t.Fatal(err)
	}
	credential := []byte(`{"id":"credential-hash","publicKey":"AQID"}`)
	if _, err := st.UsersDB.Exec(`INSERT INTO passkey_credentials
		(id,user_id,credential_id,public_key,sign_count,name,created_at)
		VALUES('legacy-passkey','usr_opaque_01','credential-hash',?,3,'Security key','2026-12-01T00:00:00Z')`, credential); err != nil {
		t.Fatal(err)
	}
	if err := st.MigrateLegacyPasskeys("caslink.example"); err != nil {
		t.Fatalf("migrate legacy passkey: %v", err)
	}
	var storedID string
	if err := st.UsersDB.QueryRow(`SELECT user_id FROM passkeys WHERE credential_id='credential-hash'`).Scan(&storedID); err != nil {
		t.Fatal(err)
	}
	if storedID != "usr_opaque_01" {
		t.Fatalf("migrated owner ID=%q, want preserved opaque ID", storedID)
	}
}

func TestLegacyAdminAndUserPasskeysWithSameIDStaySeparate(t *testing.T) {
	st := newSchemaTestStore(t)
	for _, statement := range []string{
		`INSERT INTO users(id,username,email,password_hash) VALUES(77,'legacy-user','legacy-user@example.test','hash')`,
		`INSERT INTO admins(id,username,email,password_hash) VALUES(77,'legacy-admin','legacy-admin@example.test','hash')`,
		`CREATE TABLE passkey_credentials (
			id TEXT PRIMARY KEY,user_id TEXT NOT NULL,credential_id TEXT NOT NULL UNIQUE,
			public_key BLOB NOT NULL,sign_count INTEGER NOT NULL DEFAULT 0,
			name TEXT NOT NULL DEFAULT '',aaguid TEXT NOT NULL DEFAULT '',active INTEGER NOT NULL DEFAULT 1,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,last_used DATETIME
		)`,
		`CREATE TABLE admin_passkey_credentials (
			id TEXT PRIMARY KEY,user_id TEXT NOT NULL,credential_id TEXT NOT NULL UNIQUE,
			public_key BLOB NOT NULL,sign_count INTEGER NOT NULL DEFAULT 0,
			name TEXT NOT NULL DEFAULT '',aaguid TEXT NOT NULL DEFAULT '',active INTEGER NOT NULL DEFAULT 1,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,last_used DATETIME
		)`,
	} {
		if _, err := st.UsersDB.Exec(statement); err != nil {
			t.Fatalf("prepare legacy MFA schema: %v", err)
		}
	}
	credential := []byte(`{"id":"credential-hash","publicKey":"AQID"}`)
	for _, item := range []struct {
		table, id, credentialID string
	}{
		{"passkey_credentials", "legacy-user-passkey", "user-credential"},
		{"admin_passkey_credentials", "legacy-admin-passkey", "admin-credential"},
	} {
		if _, err := st.UsersDB.Exec(`INSERT INTO `+item.table+`(id,user_id,credential_id,public_key,sign_count,name,created_at) VALUES(?, '77', ?, ?, 2, 'Security key', '2026-12-01T00:00:00Z')`, item.id, item.credentialID, credential); err != nil {
			t.Fatalf("insert legacy %s credential: %v", item.table, err)
		}
	}
	if err := st.MigrateLegacyPasskeys("caslink.example"); err != nil {
		t.Fatalf("migrate legacy passkeys: %v", err)
	}
	for _, item := range []struct {
		credentialID, userType string
	}{
		{"user-credential", "user"},
		{"admin-credential", "admin"},
	} {
		var userType, userID string
		if err := st.UsersDB.QueryRow(`SELECT user_type,user_id FROM passkeys WHERE credential_id=?`, item.credentialID).Scan(&userType, &userID); err != nil {
			t.Fatalf("read migrated %s credential owner: %v", item.userType, err)
		}
		if userType != item.userType || userID != "77" {
			t.Errorf("migrated credential owner=(%q,%q), want (%q,77)", userType, userID, item.userType)
		}
	}
	if err := st.MigrateLegacyPasskeys("caslink.example"); err != nil {
		t.Fatalf("repeat legacy passkey migration: %v", err)
	}
	var count int
	if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM passkeys WHERE user_id='77'`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("same-ID canonical passkey count=%d error=%v; want 2", count, err)
	}
}

func TestReducedPasskeyMigrationTightensCanonicalColumns(t *testing.T) {
	st := newSchemaTestStore(t)
	if _, err := st.UsersDB.Exec(`ALTER TABLE passkeys RENAME TO passkeys_current`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.Exec(`CREATE TABLE passkeys (
		id TEXT PRIMARY KEY,user_type TEXT NOT NULL,user_id TEXT NOT NULL,
		name TEXT NOT NULL,public_key TEXT NOT NULL,sign_count INTEGER NOT NULL DEFAULT 0,
		aaguid TEXT,created_at TEXT NOT NULL,last_used TEXT
	)`); err != nil {
		t.Fatal(err)
	}
	credential := `{"id":"credential-hash","publicKey":"AQID"}`
	if _, err := st.UsersDB.Exec(`INSERT INTO passkeys
		(id,user_type,user_id,name,public_key,sign_count,created_at)
		VALUES('old-passkey','user','opaque-user-id','Security key',?,2,'2026-12-01T00:00:00Z')`, credential); err != nil {
		t.Fatal(err)
	}
	if err := st.migrateReducedPasskeysTable(context.Background(), "caslink.example"); err != nil {
		t.Fatalf("migrate reduced passkeys table: %v", err)
	}
	for _, column := range []string{"credential_id", "rp_id", "credential_json"} {
		notNull, err := st.schemaColumnNotNull(context.Background(), st.usersWriteDB, "passkeys", column)
		if err != nil {
			t.Fatalf("inspect passkeys.%s: %v", column, err)
		}
		if !notNull {
			t.Errorf("passkeys.%s remains nullable after migration", column)
		}
	}
}

func TestPolymorphicAccountIDDDLTypeFollowsTextOwnerKeys(t *testing.T) {
	st := newSchemaTestStore(t)
	if _, err := st.UsersDB.Exec(`ALTER TABLE users RENAME TO users_integer_key`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.Exec(`CREATE TABLE users(id TEXT PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.Exec(`ALTER TABLE admins RENAME TO admins_integer_key`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.Exec(`CREATE TABLE admins(id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	typeName, err := st.polymorphicAccountIDDDLType(context.Background())
	if err != nil {
		t.Fatalf("resolve polymorphic owner key type: %v", err)
	}
	if typeName != "TEXT" {
		t.Fatalf("polymorphic owner key type=%q, want TEXT when either account key is text", typeName)
	}
}

func TestLegacyPrivacyRequestsMigrateWithoutChangingSourceHistory(t *testing.T) {
	dsn := fmt.Sprintf("file:%s_privacy-migration?mode=memory&cache=shared", t.Name())
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close legacy database: %v", err)
		}
	})
	legacyDDL := `CREATE TABLE user_data_requests (
		id TEXT PRIMARY KEY, subject_id TEXT NOT NULL, user_id INTEGER,
		kind TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL, cooling_until TEXT, terminal_at TEXT,
		expires_at TEXT, file_path TEXT, export_size INTEGER NOT NULL DEFAULT 0,
		error_code TEXT NOT NULL DEFAULT '', retry_count INTEGER NOT NULL DEFAULT 0,
		retry_after TEXT, status_capability_hash TEXT NOT NULL DEFAULT '',
		status_capability_expires_at TEXT, status_capability_consumed_at TEXT,
		deletion_source TEXT NOT NULL DEFAULT 'self')`
	if _, err := db.Exec(legacyDDL); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		id, subject                                                          string
		userID                                                               any
		kind, status, created, updated                                       string
		cooling, terminal, expires, path, errorCode                          string
		size, attempts                                                       int
		retryAfter, capabilityHash, capabilityExpiry, capabilityUsed, source string
	}{
		{id: "legacy-export", subject: "old-export-ref", userID: int64(420), kind: "export", status: "ready", created: "2026-01-01T00:00:00Z", updated: "2026-01-02T00:00:00Z", terminal: "2026-01-02T00:00:00Z", expires: "2026-01-09T00:00:00Z", path: "/var/lib/caslink/export.gcm", size: 123, source: "self"},
		{id: "legacy-delete-active", subject: "old-delete-ref", userID: int64(420), kind: "deletion", status: "queued", created: "2026-01-01T00:00:00Z", updated: "2026-01-01T00:00:00Z", cooling: "2026-01-02T00:00:00Z", source: "self"},
		{id: "legacy-delete-complete", subject: "old-deleted-ref", kind: "deletion", status: "completed", created: "2025-12-01T00:00:00Z", updated: "2025-12-02T00:00:00Z", terminal: "2025-12-02T00:00:00Z", capabilityHash: strings.Repeat("a", 64), capabilityExpiry: "2026-01-01T00:00:00Z", capabilityUsed: "2025-12-03T00:00:00Z", source: "self"},
	} {
		if _, err := db.Exec(`INSERT INTO user_data_requests(id,subject_id,user_id,kind,status,created_at,updated_at,cooling_until,terminal_at,expires_at,file_path,export_size,error_code,retry_count,retry_after,status_capability_hash,status_capability_expires_at,status_capability_consumed_at,deletion_source) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, row.id, row.subject, row.userID, row.kind, row.status, row.created, row.updated, nullablePrivacyLegacyTestText(row.cooling), nullablePrivacyLegacyTestText(row.terminal), nullablePrivacyLegacyTestText(row.expires), nullablePrivacyLegacyTestText(row.path), row.size, row.errorCode, row.attempts, nullablePrivacyLegacyTestText(row.retryAfter), row.capabilityHash, nullablePrivacyLegacyTestText(row.capabilityExpiry), nullablePrivacyLegacyTestText(row.capabilityUsed), row.source); err != nil {
			t.Fatalf("insert legacy row %s: %v", row.id, err)
		}
	}
	st := NewTestStore(db)
	if err := st.InitSchema(); err != nil {
		t.Fatalf("migrate legacy privacy requests: %v", err)
	}
	var exportRef, deletionRef, completedRef, oldRef string
	var exportStatus, completedStatus, exportPath string
	var exportSize int64
	if err := st.UsersDB.QueryRow(`SELECT subject_ref,status,file_path,file_size FROM privacy_requests WHERE id='legacy-export'`).Scan(&exportRef, &exportStatus, &exportPath, &exportSize); err != nil {
		t.Fatal(err)
	}
	if err := st.UsersDB.QueryRow(`SELECT subject_ref FROM privacy_requests WHERE id='legacy-delete-active'`).Scan(&deletionRef); err != nil {
		t.Fatal(err)
	}
	if err := st.UsersDB.QueryRow(`SELECT subject_ref,status,status_hash FROM privacy_requests WHERE id='legacy-delete-complete'`).Scan(&completedRef, &completedStatus, &oldRef); err != nil {
		t.Fatal(err)
	}
	if exportRef == "" || exportRef != deletionRef || exportRef == "old-export-ref" || exportStatus != "ready" || exportPath != "/var/lib/caslink/export.gcm" || exportSize != 123 {
		t.Fatalf("migrated account history lost identity or export metadata: ref=%q/%q status=%q path=%q size=%d", exportRef, deletionRef, exportStatus, exportPath, exportSize)
	}
	if completedRef == "" || completedRef == "old-deleted-ref" || completedStatus != "completed" || oldRef != strings.Repeat("a", 64) {
		t.Fatalf("migrated completed deletion metadata = ref %q status %q capability hash %q", completedRef, completedStatus, oldRef)
	}
	var capabilityExpiry, capabilityUsed int64
	if err := st.UsersDB.QueryRow(`SELECT status_expires_at,status_used_at FROM privacy_requests WHERE id='legacy-delete-complete'`).Scan(&capabilityExpiry, &capabilityUsed); err != nil {
		t.Fatal(err)
	}
	if capabilityExpiry <= capabilityUsed || capabilityUsed != 1764720000 {
		t.Fatalf("migrated capability expiry/use = %d/%d", capabilityExpiry, capabilityUsed)
	}
	var oldSubject string
	if err := st.UsersDB.QueryRow(`SELECT subject_id FROM user_data_requests WHERE id='legacy-export'`).Scan(&oldSubject); err != nil {
		t.Fatal(err)
	}
	if oldSubject != "old-export-ref" {
		t.Fatalf("legacy source history changed: subject_id=%q", oldSubject)
	}
	if err := st.InitSchema(); err != nil {
		t.Fatalf("repeat schema migration: %v", err)
	}
	var canonicalCount, sourceCount int
	if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM privacy_requests`).Scan(&canonicalCount); err != nil {
		t.Fatal(err)
	}
	if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM user_data_requests`).Scan(&sourceCount); err != nil {
		t.Fatal(err)
	}
	if canonicalCount != 3 || sourceCount != 3 {
		t.Fatalf("repeat migration rows = canonical %d source %d; want 3/3", canonicalCount, sourceCount)
	}
}

func nullablePrivacyLegacyTestText(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func TestLegacyAuditLogMovesFromUsersToServerDatabase(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.InitSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.Exec(`CREATE TABLE audit_log (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER,
		user_type TEXT,
		action TEXT NOT NULL,
		resource TEXT,
		details TEXT,
		ip_address TEXT,
		user_agent TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		source TEXT NOT NULL DEFAULT 'api'
	)`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.Exec(`INSERT INTO audit_log (id,user_id,user_type,action,resource,details,ip_address,user_agent,created_at,source) VALUES (7,42,'admin','admin.login','session:7','mfa=true','127.0.0.1','agent','2026-01-01T00:00:00Z','web')`); err != nil {
		t.Fatal(err)
	}
	if err := st.migrateAuditLogToServer(context.Background()); err != nil {
		t.Fatal(err)
	}
	var action, details, category, actorType, actorID, targetType, targetID string
	var timestamp int64
	if err := st.ServerDB.QueryRow(`SELECT timestamp, action, details, category, actor_type, actor_id, target_type, target_id FROM audit_log WHERE id=7`).Scan(&timestamp, &action, &details, &category, &actorType, &actorID, &targetType, &targetID); err != nil {
		t.Fatal(err)
	}
	if timestamp == 0 || action != "admin.login" || !strings.Contains(details, "mfa=true") || category != "admin" || actorType != "admin" || actorID != "42" || targetType != "session" || targetID != "7" {
		t.Errorf("migrated audit row = %d/%q/%q/%q/%q/%q/%q/%q", timestamp, action, details, category, actorType, actorID, targetType, targetID)
	}
	if exists, err := st.schemaColumnExists(context.Background(), st.writer(UsersRole), "audit_log", "action"); err != nil || exists {
		t.Errorf("legacy users.db audit table still exists: exists=%t err=%v", exists, err)
	}
}

func TestLegacyOrganizationTokensAreRevoked(t *testing.T) {
	st := newSchemaTestStore(t)
	ctx := context.Background()
	if _, err := st.UsersDB.ExecContext(ctx, `DELETE FROM schema_migrations WHERE id=?`, legacyOrgTokenMigrationID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `CREATE TABLE org_tokens (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		org_id INTEGER NOT NULL,
		created_by INTEGER NOT NULL,
		name TEXT NOT NULL,
		token_hash TEXT NOT NULL UNIQUE,
		permissions TEXT NOT NULL DEFAULT '[]',
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		expires_at DATETIME,
		last_used_at DATETIME,
		active INTEGER NOT NULL DEFAULT 1,
		FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE,
		FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE CASCADE
	)`); err != nil {
		t.Fatal(err)
	}
	creator, err := st.UsersDB.ExecContext(ctx, `INSERT INTO users(username,email,password_hash) VALUES('token-creator','token-creator@example.test','hash')`)
	if err != nil {
		t.Fatal(err)
	}
	creatorID, err := creator.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := st.UsersDB.ExecContext(ctx, `INSERT INTO users(username,email,password_hash) VALUES('token-owner','token-owner@example.test','hash')`)
	if err != nil {
		t.Fatal(err)
	}
	ownerID, err := owner.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	organization, err := st.UsersDB.ExecContext(ctx, `INSERT INTO organizations(name,slug,owner_id) VALUES('Token Migration Org','token-migration-org',?)`, ownerID)
	if err != nil {
		t.Fatal(err)
	}
	organizationID, err := organization.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO org_members(org_id,user_id,role) VALUES(?,?,'member')`, organizationID, creatorID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO org_tokens(org_id,created_by,name,token_hash,permissions,expires_at) VALUES(?,?,?,?,?,?)`, organizationID, creatorID, "legacy-token", "legacy-token-hash", `["read"]`, time.Now().UTC().Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO org_tokens(org_id,created_by,name,token_hash,permissions,active) VALUES(?,?,?,?,?,0)`, organizationID, creatorID, "inactive-legacy-token", "inactive-legacy-hash", `["read"]`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO org_tokens(org_id,created_by,name,token_hash,permissions) VALUES(?,?,?,?,?)`, organizationID, creatorID, "unsupported-legacy-token", "unsupported-legacy-hash", `["delete"]`); err != nil {
		t.Fatal(err)
	}
	if err := st.migrateLegacyOrgTokens(ctx); err != nil {
		t.Fatalf("migrateLegacyOrgTokens: %v", err)
	}
	if tableExists(t, st.usersWriteDB, "org_tokens") {
		t.Fatal("legacy organization token table remains after successful migration")
	}
	for _, tokenHash := range []string{"legacy-token-hash", "inactive-legacy-hash", "unsupported-legacy-hash"} {
		var revoked, active int
		if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM revoked_tokens WHERE token_hash=?`, tokenHash).Scan(&revoked); err != nil {
			t.Fatal(err)
		}
		if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM tokens WHERE token_hash=?`, tokenHash).Scan(&active); err != nil {
			t.Fatal(err)
		}
		if revoked != 1 || active != 0 {
			t.Errorf("legacy token %q revoked rows=%d active rows=%d; want revoked=1 active=0", tokenHash, revoked, active)
		}
	}
	if _, err := st.UsersDB.ExecContext(ctx, `DELETE FROM org_members WHERE user_id=?`, creatorID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `DELETE FROM users WHERE id=?`, creatorID); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM revoked_tokens WHERE token_hash IN (?,?,?)`, "legacy-token-hash", "inactive-legacy-hash", "unsupported-legacy-hash").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("retired organization token hashes after creator deletion = %d, want 3", count)
	}
}

func TestLegacyServerAuditSchemaMigratesToCanonicalColumns(t *testing.T) {
	st := newSchemaTestStore(t)
	if _, err := st.ServerDB.Exec(`DROP TABLE audit_log`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ServerDB.Exec(`CREATE TABLE audit_log (
		id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, user_type TEXT,
		action TEXT NOT NULL, resource TEXT, details TEXT, ip_address TEXT,
		user_agent TEXT, created_at DATETIME, source TEXT NOT NULL DEFAULT 'api'
	)`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ServerDB.Exec(`INSERT INTO audit_log (id,user_id,user_type,action,resource,details,ip_address,user_agent,created_at,source)
		VALUES (9,12,'admin','admin.settings_changed','config:branding','updated','203.0.113.4','browser','2026-01-02T03:04:05Z','web')`); err != nil {
		t.Fatal(err)
	}
	if err := st.migrateAuditMirrorSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	var action, category, actorType, actorID, targetType, targetID, details string
	var timestamp int64
	if err := st.ServerDB.QueryRow(`SELECT timestamp,action,category,actor_type,actor_id,target_type,target_id,details FROM audit_log WHERE id=9`).Scan(&timestamp, &action, &category, &actorType, &actorID, &targetType, &targetID, &details); err != nil {
		t.Fatal(err)
	}
	if timestamp != 1767323045 || action != "admin.settings_changed" || category != "admin" || actorType != "admin" || actorID != "12" || targetType != "config" || targetID != "branding" || !strings.Contains(details, "updated") || !strings.Contains(details, "browser") {
		t.Errorf("canonical audit row = %d/%q/%q/%q/%q/%q/%q/%q", timestamp, action, category, actorType, actorID, targetType, targetID, details)
	}
	if exists, err := st.schemaColumnExists(context.Background(), st.writer(ServerRole), "audit_log", "user_id"); err != nil || exists {
		t.Errorf("legacy audit column remains: exists=%t err=%v", exists, err)
	}
}

func TestLegacyOwnedURLTablesMoveToUsersDatabase(t *testing.T) {
	dataDir := t.TempDir()
	databaseDir := filepath.Join(dataDir, "db")
	if err := os.MkdirAll(databaseDir, 0700); err != nil {
		t.Fatal(err)
	}
	serverPath := filepath.Join(databaseDir, "server.db")
	legacy, legacyRead, err := openSQLiteHandles(serverPath, &dbMetricsObserver{role: "server"})
	if err != nil {
		t.Fatal(err)
	}
	legacySchema := []string{
		`CREATE TABLE urls (id INTEGER PRIMARY KEY AUTOINCREMENT,short_code TEXT NOT NULL UNIQUE,long_url TEXT NOT NULL,title TEXT,description TEXT,user_id INTEGER,org_id INTEGER,custom_code BOOLEAN DEFAULT 0,password_hash TEXT,expires_at DATETIME,visibility TEXT NOT NULL DEFAULT 'public',tags TEXT,utm_source TEXT,utm_medium TEXT,utm_campaign TEXT,utm_term TEXT,utm_content TEXT,geo_mode TEXT NOT NULL DEFAULT 'none',geo_countries TEXT,mobile_url TEXT,desktop_url TEXT,tablet_url TEXT,created_at DATETIME DEFAULT CURRENT_TIMESTAMP,updated_at DATETIME DEFAULT CURRENT_TIMESTAMP)`,
		`CREATE TABLE clicks (id INTEGER PRIMARY KEY AUTOINCREMENT,url_id INTEGER NOT NULL,ip_hash TEXT,country TEXT,city TEXT,user_agent TEXT,referrer TEXT,browser TEXT,os TEXT,device TEXT,is_bot BOOLEAN DEFAULT 0,clicked_at DATETIME DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(url_id) REFERENCES urls(id) ON DELETE CASCADE)`,
		`CREATE TABLE click_daily_stats (id INTEGER PRIMARY KEY AUTOINCREMENT,url_id INTEGER NOT NULL,date DATE NOT NULL,clicks INTEGER DEFAULT 0,unique_ips INTEGER DEFAULT 0,UNIQUE(url_id,date),FOREIGN KEY(url_id) REFERENCES urls(id) ON DELETE CASCADE)`,
		`CREATE TABLE qr_codes (id INTEGER PRIMARY KEY AUTOINCREMENT,url_id INTEGER NOT NULL,format TEXT NOT NULL,size INTEGER NOT NULL,style TEXT,data BLOB NOT NULL,created_at DATETIME DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(url_id) REFERENCES urls(id) ON DELETE CASCADE)`,
	}
	for _, statement := range legacySchema {
		if _, err := legacy.Exec(statement); err != nil {
			t.Fatalf("create legacy table: %v", err)
		}
	}
	if _, err := legacy.Exec(`INSERT INTO urls(id,short_code,long_url,user_id,created_at,updated_at) VALUES(17,'migrate1','https://example.test/',42,'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Exec(`INSERT INTO clicks(id,url_id,ip_hash,clicked_at) VALUES(25,17,'hash','2026-01-02T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Exec(`INSERT INTO click_daily_stats(id,url_id,date,clicks,unique_ips) VALUES(31,17,'2026-01-02',1,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Exec(`INSERT INTO qr_codes(id,url_id,format,size,data) VALUES(38,17,'png',200,?)`, []byte("qr")); err != nil {
		t.Fatal(err)
	}
	if err := legacyRead.Close(); err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}

	st, err := openStoreWithDBDir("sqlite", "", 0, "", "", "", "", dataDir, databaseDir)
	if err != nil {
		t.Fatalf("open migrated store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close migrated store: %v", err)
		}
	})
	for table, want := range map[string]int{"urls": 1, "clicks": 1, "click_daily_stats": 1, "qr_codes": 1} {
		var count int
		if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&count); err != nil {
			t.Fatalf("count migrated %s: %v", table, err)
		}
		if count != want {
			t.Errorf("migrated %s rows = %d, want %d", table, count, want)
		}
		if tableExists(t, st.serverWriteDB, table) {
			t.Errorf("legacy table %q remains in server.db", table)
		}
	}
	var code string
	if err := st.UsersDB.QueryRow(`SELECT short_code FROM urls WHERE id=17`).Scan(&code); err != nil || code != "migrate1" {
		t.Fatalf("migrated URL = %q, err %v", code, err)
	}
	if err := st.InitSchema(); err != nil {
		t.Fatalf("repeat schema initialization: %v", err)
	}
}

// TestInitSchemaIsIdempotent verifies InitSchema can be run repeatedly
// against the same database without error, which is required since it runs
// on every server startup (CREATE TABLE IF NOT EXISTS + ALTER TABLE ADD
// COLUMN failures silently ignored).
func TestInitSchemaIsIdempotent(t *testing.T) {
	st := newSchemaTestStore(t)

	for i := 0; i < 3; i++ {
		if err := st.InitSchema(); err != nil {
			t.Fatalf("InitSchema run %d failed: %v", i+1, err)
		}
	}
}

func TestInitSchemaUpgradesOlderTableBeforeRecreatingIndexes(t *testing.T) {
	st := newSchemaTestStore(t)
	if _, err := st.serverWriteDB.Exec(`DROP INDEX idx_admin_sessions_idp`); err != nil {
		t.Fatalf("drop newer schema index: %v", err)
	}
	if _, err := st.serverWriteDB.Exec(`ALTER TABLE admin_sessions DROP COLUMN idp_sub`); err != nil {
		t.Fatalf("remove newer schema column: %v", err)
	}
	if columnExists(t, st.serverWriteDB, "admin_sessions", "idp_sub") {
		t.Fatal("admin_sessions.idp_sub still exists before upgrade")
	}

	for run := 1; run <= 2; run++ {
		if err := st.InitSchema(); err != nil {
			t.Fatalf("InitSchema upgrade run %d failed: %v", run, err)
		}
	}
	if !columnExists(t, st.serverWriteDB, "admin_sessions", "idp_sub") {
		t.Fatal("InitSchema did not restore admin_sessions.idp_sub")
	}
	var indexCount int
	if err := st.serverWriteDB.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_admin_sessions_idp'`).Scan(&indexCount); err != nil {
		t.Fatalf("inspect recreated index: %v", err)
	}
	if indexCount != 1 {
		t.Fatalf("idx_admin_sessions_idp count = %d, want 1", indexCount)
	}
}

func TestMigrateSessionPasswordRestrictionsToAccounts(t *testing.T) {
	openDB := func(name string) *sql.DB {
		db, err := sql.Open("sqlite", fmt.Sprintf("file:%s?mode=memory&cache=shared&_fk=1", name))
		if err != nil {
			t.Fatalf("open %s: %v", name, err)
		}
		t.Cleanup(func() {
			if err := db.Close(); err != nil {
				t.Errorf("close %s: %v", name, err)
			}
		})
		return db
	}
	st := NewTestStoreWithDatabases(openDB("server-"+t.Name()), openDB("users-"+t.Name()))
	if err := st.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	if _, err := st.serverWriteDB.Exec(`ALTER TABLE admin_sessions ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.usersWriteDB.Exec(`ALTER TABLE user_sessions ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0`); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"admins", "users"} {
		if _, err := st.usersWriteDB.Exec(`ALTER TABLE ` + table + ` ADD COLUMN password_temporary INTEGER NOT NULL DEFAULT 0`); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.usersWriteDB.Exec(`INSERT INTO admins(username,email,password_hash) VALUES('legacy-admin','legacy-admin@example.test','hash')`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.usersWriteDB.Exec(`INSERT INTO users(username,email,password_hash) VALUES('legacy-user','legacy-user@example.test','hash')`); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"admins", "users"} {
		if _, err := st.usersWriteDB.Exec(`UPDATE ` + table + ` SET password_temporary=1,password_changed_at='2026-01-01 00:00:00' WHERE id=1`); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.serverWriteDB.Exec(`INSERT INTO admin_sessions(id,admin_id,expires_at,must_change_password) VALUES('legacy-admin-session',1,?,1)`, time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.usersWriteDB.Exec(`INSERT INTO user_sessions(id,user_id,expires_at,must_change_password) VALUES('legacy-user-session',1,?,1)`, time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if err := st.migrateSessionPasswordRestrictions(context.Background()); err != nil {
		t.Fatalf("migrateSessionPasswordRestrictions: %v", err)
	}
	for _, account := range []struct {
		table, sessionTable string
		sessionDB           *sql.DB
	}{{"admins", "admin_sessions", st.serverWriteDB}, {"users", "user_sessions", st.usersWriteDB}} {
		var restricted, legacyRestricted bool
		var changedAt int64
		if err := st.usersWriteDB.QueryRow(`SELECT must_change_password,password_changed_at FROM `+account.table+` WHERE id=1`).Scan(&restricted, &changedAt); err != nil {
			t.Fatal(err)
		}
		sessionID := "legacy-admin-session"
		if account.sessionTable == "user_sessions" {
			sessionID = "legacy-user-session"
		}
		if err := account.sessionDB.QueryRow(`SELECT must_change_password FROM `+account.sessionTable+` WHERE id=?`, sessionID).Scan(&legacyRestricted); err != nil {
			t.Fatal(err)
		}
		if !restricted || legacyRestricted || changedAt != time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC).Unix() {
			t.Errorf("%s account restriction=%v, legacy session restriction=%v, password_changed_at=%d; want true, false, and migrated Unix seconds", account.table, restricted, legacyRestricted, changedAt)
		}
	}
}

// TestInitSchemaAddedColumnsPresent checks a representative sample of the
// ALTER TABLE ADD COLUMN statements actually land, since SQLite has no
// "ADD COLUMN IF NOT EXISTS" and failures there are silently swallowed —
// a typo in a column/table name would otherwise never surface as a test
// failure.
func TestInitSchemaAddedColumnsPresent(t *testing.T) {
	st := newSchemaTestStore(t)

	if !columnExists(t, st.serverWriteDB, "urls", "geo_mode") {
		t.Errorf("expected urls.geo_mode column to exist")
	}
	if !columnExists(t, st.serverWriteDB, "urls", "tags") {
		t.Errorf("expected urls.tags column to exist")
	}
	if !columnExists(t, st.usersWriteDB, "users", "display_name") {
		t.Errorf("expected users.display_name column to exist")
	}
	if !columnExists(t, st.usersWriteDB, "users", "bio") {
		t.Errorf("expected users.bio column to exist")
	}
	for _, column := range []string{"location", "website"} {
		if !columnExists(t, st.usersWriteDB, "users", column) {
			t.Errorf("expected users.%s column to exist", column)
		}
	}
	for _, table := range []string{"admins", "users"} {
		for _, column := range []string{"password_changed_at"} {
			if !columnExists(t, st.usersWriteDB, table, column) {
				t.Errorf("expected %s.%s column to exist", table, column)
			}
		}
		if !columnExists(t, st.usersWriteDB, table, "must_change_password") {
			t.Errorf("expected %s.must_change_password account column to exist", table)
		}
	}
	if columnExists(t, st.serverWriteDB, "admin_sessions", "must_change_password") || columnExists(t, st.usersWriteDB, "user_sessions", "must_change_password") {
		t.Errorf("forced password-change flags must not be stored on session tables")
	}
	for _, column := range []string{"state", "pending_expires_at"} {
		if !columnExists(t, st.usersWriteDB, "totp_secrets", column) {
			t.Errorf("expected canonical totp_secrets.%s column to exist", column)
		}
	}
	for _, table := range []string{"admins", "users"} {
		for _, column := range []string{"totp_secret", "totp_enabled"} {
			if columnExists(t, st.usersWriteDB, table, column) {
				t.Errorf("fresh schema must not create legacy %s.%s", table, column)
			}
		}
	}
}

func TestInitSchemaMigratesLegacyTOTPColumnsTransactionally(t *testing.T) {
	st := newSchemaTestStore(t)
	for _, table := range []string{"admins", "users"} {
		if _, err := st.UsersDB.Exec(`ALTER TABLE ` + table + ` ADD COLUMN totp_secret TEXT`); err != nil {
			t.Fatalf("add legacy %s.totp_secret: %v", table, err)
		}
		if _, err := st.UsersDB.Exec(`ALTER TABLE ` + table + ` ADD COLUMN totp_enabled BOOLEAN DEFAULT 0`); err != nil {
			t.Fatalf("add legacy %s.totp_enabled: %v", table, err)
		}
	}
	if _, err := st.UsersDB.Exec(`INSERT INTO admins (id,username,email,password_hash,totp_secret,totp_enabled) VALUES (41,'legacy-admin','legacy-admin@example.test','hash','enc:v1:admin-cipher',1),(42,'existing-admin','existing-admin@example.test','hash','enc:v1:must-not-replace',1)`); err != nil {
		t.Fatalf("insert legacy admins: %v", err)
	}
	if _, err := st.UsersDB.Exec(`INSERT INTO users (id,username,email,password_hash,totp_secret,totp_enabled) VALUES (41,'legacy-user-collision','legacy-collision@example.test','hash','enc:v1:user-cipher',1),(51,'legacy-user','legacy-user@example.test','hash','enc:v1:user-cipher-51',1)`); err != nil {
		t.Fatalf("insert legacy users: %v", err)
	}
	if _, err := st.UsersDB.Exec(`INSERT INTO totp_secrets (user_type,user_id,secret,state,pending_expires_at,created_at) VALUES ('admin',42,'existing-cipher','active',NULL,1)`); err != nil {
		t.Fatalf("insert canonical admin TOTP: %v", err)
	}

	if err := st.InitSchema(); err != nil {
		t.Fatalf("migrate legacy TOTP columns: %v", err)
	}
	for _, item := range []struct {
		userType string
		userID   int
		want     string
	}{{"admin", 41, "enc:v1:admin-cipher"}, {"admin", 42, "existing-cipher"}, {"user", 41, "enc:v1:user-cipher"}, {"user", 51, "enc:v1:user-cipher-51"}} {
		var got string
		if err := st.UsersDB.QueryRow(`SELECT secret FROM totp_secrets WHERE user_type=? AND user_id=?`, item.userType, item.userID).Scan(&got); err != nil {
			t.Fatalf("read %s %d canonical TOTP: %v", item.userType, item.userID, err)
		}
		if got != item.want {
			t.Errorf("%s %d TOTP secret = %q, want byte-preserved %q", item.userType, item.userID, got, item.want)
		}
	}
	for _, table := range []string{"admins", "users"} {
		var remaining int
		if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM ` + table + ` WHERE totp_secret IS NOT NULL OR totp_enabled<>0`).Scan(&remaining); err != nil {
			t.Fatalf("check cleared legacy %s columns: %v", table, err)
		}
		if remaining != 0 {
			t.Errorf("%s has %d rows with legacy TOTP values after migration", table, remaining)
		}
	}
	if err := st.InitSchema(); err != nil {
		t.Fatalf("repeat TOTP migration: %v", err)
	}
	var total int
	if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM totp_secrets`).Scan(&total); err != nil || total != 4 {
		t.Fatalf("canonical TOTP rows = %d, err %v; want 4", total, err)
	}
}

func TestLegacyTwoFactorColumnsAreEncryptedAndOnlyActiveRowsMigrate(t *testing.T) {
	st := newSchemaTestStore(t)
	for _, statement := range []string{
		`ALTER TABLE admins ADD COLUMN two_factor_secret TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE admins ADD COLUMN two_factor_enabled BOOLEAN NOT NULL DEFAULT 0`,
		`INSERT INTO admins(id,username,email,password_hash,two_factor_secret,two_factor_enabled) VALUES(73,'legacy-encrypted','legacy-encrypted@example.test','hash','plaintext-secret',1),(74,'legacy-pending','legacy-pending@example.test','hash','unfinished-secret',0)`,
	} {
		if _, err := st.UsersDB.Exec(statement); err != nil {
			t.Fatalf("prepare legacy TOTP columns: %v", err)
		}
	}
	key := make([]byte, appcrypto.KeySize)
	if err := st.SetMFAEncryptionKey(key); err != nil {
		t.Fatalf("migrate legacy plaintext TOTP: %v", err)
	}
	var secret, state string
	if err := st.UsersDB.QueryRow(`SELECT secret,state FROM totp_secrets WHERE user_type='admin' AND user_id=73`).Scan(&secret, &state); err != nil {
		t.Fatalf("read encrypted canonical TOTP: %v", err)
	}
	if state != "active" || !strings.HasPrefix(secret, "enc:v1:") {
		t.Fatalf("migrated TOTP state=%q secret=%q; want active encrypted secret", state, secret)
	}
	plaintext, err := appcrypto.DecryptGCM(key, strings.TrimPrefix(secret, "enc:v1:"))
	if err != nil || string(plaintext) != "plaintext-secret" {
		t.Fatalf("decrypt migrated TOTP secret=%q error=%v", plaintext, err)
	}
	var pendingCount int
	if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM totp_secrets WHERE user_type='admin' AND user_id=74`).Scan(&pendingCount); err != nil || pendingCount != 0 {
		t.Fatalf("unfinished TOTP rows migrated=%d error=%v; want none", pendingCount, err)
	}
	var resetSecret string
	var resetEnabled int
	if err := st.UsersDB.QueryRow(`SELECT two_factor_secret,two_factor_enabled FROM admins WHERE id=74`).Scan(&resetSecret, &resetEnabled); err != nil || resetSecret != "" || resetEnabled != 0 {
		t.Fatalf("legacy unfinished TOTP fields secret=%q enabled=%d error=%v", resetSecret, resetEnabled, err)
	}
}

func TestLegacyHistoricalTOTPColumnsPreserveTextAccountID(t *testing.T) {
	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared&_fk=1", t.Name())
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	if _, err := db.Exec(`CREATE TABLE users (
		id TEXT PRIMARY KEY,
		username TEXT NOT NULL UNIQUE,
		email TEXT UNIQUE,
		password_hash TEXT NOT NULL,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		two_fa_secret TEXT DEFAULT '',
		two_fa_enabled BOOLEAN DEFAULT FALSE
	)`); err != nil {
		t.Fatal(err)
	}
	const userID = "0123456789abcdef0123456789abcdef"
	if _, err := db.Exec(`INSERT INTO users(id,username,email,password_hash,two_fa_secret,two_fa_enabled) VALUES(?,?,?,?,'historical-secret',1)`, userID, "historical", "historical@example.test", "hash"); err != nil {
		t.Fatal(err)
	}
	st := NewTestStore(db)
	if err := st.InitSchema(); err != nil {
		t.Fatalf("initialize schema over historical text key: %v", err)
	}
	key := make([]byte, appcrypto.KeySize)
	if err := st.SetMFAEncryptionKey(key); err != nil {
		t.Fatalf("migrate historical two_fa columns: %v", err)
	}
	var migratedID, secret string
	if err := db.QueryRow(`SELECT user_id,secret FROM totp_secrets WHERE user_type='user'`).Scan(&migratedID, &secret); err != nil {
		t.Fatalf("read migrated historical TOTP row: %v", err)
	}
	if migratedID != userID || !strings.HasPrefix(secret, "enc:v1:") {
		t.Fatalf("migrated user ID=%q secret prefix=%q; want original text ID and encrypted secret", migratedID, secret[:min(len(secret), len("enc:v1:"))])
	}
	plain, err := appcrypto.DecryptGCM(key, strings.TrimPrefix(secret, "enc:v1:"))
	if err != nil || string(plain) != "historical-secret" {
		t.Fatalf("decrypted historical TOTP=%q error=%v", plain, err)
	}
	var clearedSecret sql.NullString
	var enabled bool
	if err := db.QueryRow(`SELECT two_fa_secret,two_fa_enabled FROM users WHERE id=?`, userID).Scan(&clearedSecret, &enabled); err != nil {
		t.Fatal(err)
	}
	if (clearedSecret.Valid && clearedSecret.String != "") || enabled {
		t.Fatalf("historical TOTP source remains secret_present=%t enabled=%t", clearedSecret.Valid && clearedSecret.String != "", enabled)
	}
}

func TestLegacyTOTPBackupHashesMigrateToSharedRecoveryKeys(t *testing.T) {
	st := newSchemaTestStore(t)
	if _, err := st.UsersDB.Exec(`ALTER TABLE totp_secrets ADD COLUMN backup_codes TEXT`); err != nil {
		t.Fatalf("add legacy backup-code column: %v", err)
	}
	adminHash := strings.Repeat("a", 64)
	userHash := strings.Repeat("b", 64)
	invalidHash := "plaintext-recovery-code"
	for _, item := range []struct {
		userType string
		userID   int
		hashes   string
	}{{"admin", 18, fmt.Sprintf(`["%s"]`, adminHash)}, {"user", 18, fmt.Sprintf(`["%s","%s"]`, userHash, invalidHash)}} {
		if _, err := st.UsersDB.Exec(`INSERT INTO totp_secrets(user_type,user_id,secret,state,backup_codes) VALUES(?,?,'enc:v1:secret','active',?)`, item.userType, item.userID, item.hashes); err != nil {
			t.Fatalf("insert legacy %s recovery hashes: %v", item.userType, err)
		}
	}
	if err := st.InitSchema(); err != nil {
		t.Fatalf("migrate legacy TOTP recovery hashes: %v", err)
	}
	for _, item := range []struct {
		userType string
		userID   int
		hash     string
	}{{"admin", 18, adminHash}, {"user", 18, userHash}} {
		var count int
		if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM recovery_keys WHERE user_type=? AND user_id=? AND key_hash=? AND state='active' AND used_at IS NULL`, item.userType, item.userID, item.hash).Scan(&count); err != nil || count != 1 {
			t.Errorf("%s %d migrated recovery-key count=%d error=%v; want 1", item.userType, item.userID, count, err)
		}
	}
	var total int
	if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM recovery_keys`).Scan(&total); err != nil || total != 2 {
		t.Fatalf("migrated recovery-key total=%d error=%v; want 2", total, err)
	}
	if err := st.InitSchema(); err != nil {
		t.Fatalf("repeat legacy TOTP recovery migration: %v", err)
	}
	if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM recovery_keys`).Scan(&total); err != nil || total != 2 {
		t.Fatalf("repeated recovery-key total=%d error=%v; want 2", total, err)
	}
}

func TestLegacyRecoveryKeysMigrateIdempotentlyAndPreserveSource(t *testing.T) {
	st := newSchemaTestStore(t)
	if _, err := st.UsersDB.Exec(`INSERT INTO users(id,username,email,password_hash) VALUES(1,'legacy-owner','legacy-owner@example.test','hash')`); err != nil {
		t.Fatalf("create legacy recovery-key owner: %v", err)
	}
	if _, err := st.UsersDB.Exec(`ALTER TABLE recovery_keys RENAME TO recovery_keys_displaced`); err != nil {
		t.Fatalf("prepare legacy recovery-key schema: %v", err)
	}
	if _, err := st.UsersDB.Exec(`CREATE TABLE recovery_keys (id TEXT PRIMARY KEY,user_id TEXT NOT NULL,key_hash TEXT NOT NULL,used INTEGER NOT NULL DEFAULT 0,used_at DATETIME,created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatalf("create legacy recovery-key schema: %v", err)
	}
	if _, err := st.UsersDB.Exec(`INSERT INTO recovery_keys(id,user_id,key_hash,used,created_at) VALUES('legacy-unused','1',? ,0,'2026-01-02 03:04:05'),('legacy-used','1',?,1,'2026-01-02 03:04:05')`, strings.Repeat("a", 64), strings.Repeat("b", 64)); err != nil {
		t.Fatalf("insert legacy recovery keys: %v", err)
	}
	if err := st.InitSchema(); err != nil {
		t.Fatalf("migrate recovery keys: %v", err)
	}
	var count int
	if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM recovery_keys WHERE user_type='user' AND user_id=1 AND state='active'`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("canonical recovery-key count=%d error=%v; want 2", count, err)
	}
	var usedAt sql.NullInt64
	if err := st.UsersDB.QueryRow(`SELECT used_at FROM recovery_keys WHERE key_hash=?`, strings.Repeat("b", 64)).Scan(&usedAt); err != nil || !usedAt.Valid {
		t.Fatalf("used recovery key timestamp=%+v error=%v; want timestamp", usedAt, err)
	}
	if !tableExists(t, st.usersWriteDB, "legacy_mfa_recovery_keys") {
		t.Fatal("legacy recovery-key source table was not preserved")
	}
	var sourceCount int
	if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM legacy_mfa_recovery_keys`).Scan(&sourceCount); err != nil || sourceCount != 2 {
		t.Fatalf("preserved legacy recovery-key rows=%d error=%v; want 2", sourceCount, err)
	}
	if err := st.InitSchema(); err != nil {
		t.Fatalf("repeat recovery-key migration: %v", err)
	}
	if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM recovery_keys`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("repeated recovery-key migration count=%d error=%v; want 2", count, err)
	}
}

func TestLegacyRecoveryKeyMigrationRollsBackUnmappableAccount(t *testing.T) {
	st := newSchemaTestStore(t)
	if _, err := st.UsersDB.Exec(`ALTER TABLE recovery_keys RENAME TO recovery_keys_displaced`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.Exec(`CREATE TABLE recovery_keys (id TEXT PRIMARY KEY,user_id TEXT NOT NULL,key_hash TEXT NOT NULL,used INTEGER NOT NULL DEFAULT 0,used_at DATETIME,created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.Exec(`INSERT INTO recovery_keys(id,user_id,key_hash,used) VALUES('unmappable','not-an-id',?,0)`, strings.Repeat("c", 64)); err != nil {
		t.Fatal(err)
	}
	if err := st.InitSchema(); err == nil {
		t.Fatal("expected migration to reject an unmappable legacy account ID")
	}
	if !tableExists(t, st.usersWriteDB, "recovery_keys") || tableExists(t, st.usersWriteDB, "legacy_mfa_recovery_keys") {
		t.Fatal("failed migration changed the legacy source table")
	}
	var marker int
	if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE id='mfa:recovery_keys:v1'`).Scan(&marker); err != nil || marker != 0 {
		t.Fatalf("failed migration marker count=%d error=%v; want 0", marker, err)
	}
	var staged int
	if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM mfa_recovery_keys_new`).Scan(&staged); err != nil || staged != 0 {
		t.Fatalf("rollback left %d staged recovery rows error=%v", staged, err)
	}
}

// TestCloseHandlesNilAndPartialStores ensures Close never panics on a
// zero-value Store or a Store with only one of the two DBs set, and that a
// non-nil error from ServerDB.Close is still returned even when UsersDB is
// nil (or vice versa).
func TestCloseHandlesNilAndPartialStores(t *testing.T) {
	// Zero-value store — both DBs nil.
	empty := &Store{}
	if err := empty.Close(); err != nil {
		t.Fatalf("Close on empty store returned error: %v", err)
	}

	// Only ServerDB set.
	db, err := sql.Open("sqlite", "file::memory:")
	if err != nil {
		t.Fatalf("open failed: %v", err)
	}
	serverOnly := &Store{ServerDB: db}
	if err := serverOnly.Close(); err != nil {
		t.Fatalf("Close with only ServerDB set returned error: %v", err)
	}

	// Closing again must not panic even though the underlying DB is closed.
	if err := serverOnly.Close(); err != nil {
		t.Fatalf("second Close call returned error: %v", err)
	}
}

// TestOpenStoreWithConfigSQLiteCreatesFilesAndSchema exercises the full
// SQLite path through OpenStoreWithConfig (and therefore Open, openSQLite,
// InitSchema) end to end, using a t.TempDir() so nothing touches the
// project tree.
func TestOpenStoreWithConfigSQLiteCreatesFilesAndSchema(t *testing.T) {
	dataDir := t.TempDir()

	st, err := Open(dataDir)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			t.Errorf("close test store: %v", err)
		}
	}()

	if st.DBType() != "sqlite" {
		t.Fatalf("expected sqlite driver, got %q", st.DBType())
	}
	if st.DBLocality() != "local" {
		t.Fatalf("expected local locality, got %q", st.DBLocality())
	}
	if err := st.Ping(); err != nil {
		t.Fatalf("Ping failed: %v", err)
	}
	if !tableExists(t, st.usersWriteDB, "urls") {
		t.Errorf("expected urls table to exist in users.db after Open")
	}
	if tableExists(t, st.serverWriteDB, "urls") {
		t.Errorf("urls table must not remain in server.db after Open")
	}
	if !tableExists(t, st.usersWriteDB, "users") {
		t.Errorf("expected users table to exist after Open")
	}

	serverPath := filepath.Join(dataDir, "db", "server.db")
	usersPath := filepath.Join(dataDir, "db", "users.db")
	if !fileExists(serverPath) {
		t.Errorf("expected server.db to be created at %s", serverPath)
	}
	if !fileExists(usersPath) {
		t.Errorf("expected users.db to be created at %s", usersPath)
	}
}

// TestOpenStoreWithConfigSQLiteMissingDataDirIsCreated verifies that a
// dataDir which doesn't exist yet is created on demand (via openSQLite's
// MkdirAll), matching first-run behavior.
func TestOpenStoreWithConfigSQLiteMissingDataDirIsCreated(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "does", "not", "exist", "yet")

	st, err := Open(dataDir)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			t.Errorf("close test store: %v", err)
		}
	}()

	if !fileExists(filepath.Join(dataDir, "db", "server.db")) {
		t.Errorf("expected server.db to be created under the missing dataDir")
	}
}

func TestOpenStoreWithRuntimeConfigUsesDatabaseDir(t *testing.T) {
	dataDir := t.TempDir()
	databaseDir := filepath.Join(t.TempDir(), "sqlite")
	backupDir := filepath.Join(t.TempDir(), "configured-backups")
	t.Setenv("DATABASE_DIR", databaseDir)
	store, err := OpenStoreWithRuntimeConfig(config.DatabaseConfig{Driver: "sqlite"}, config.CacheConfig{}, "", dataDir, backupDir)
	if err != nil {
		t.Fatalf("OpenStoreWithRuntimeConfig failed: %v", err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close test store: %v", err)
		}
	}()
	if store.premigrationBackupDir != backupDir {
		t.Fatalf("pre-migration backup directory = %q, want configured path %q", store.premigrationBackupDir, backupDir)
	}
	for _, name := range []string{"server.db", "users.db"} {
		if !fileExists(filepath.Join(databaseDir, name)) {
			t.Errorf("expected %s under DATABASE_DIR %s", name, databaseDir)
		}
		if fileExists(filepath.Join(dataDir, "db", name)) {
			t.Errorf("unexpected %s under dataDir/db when DATABASE_DIR is set", name)
		}
	}
}

// TestPingReportsErrorAfterClose ensures Ping surfaces the underlying error
// once the pool has been closed rather than silently succeeding.
func TestPingReportsErrorAfterClose(t *testing.T) {
	st := newSchemaTestStore(t)
	if err := st.ServerDB.Close(); err != nil {
		t.Fatalf("failed to close ServerDB: %v", err)
	}

	if err := st.Ping(); err == nil {
		t.Fatalf("expected Ping to fail after ServerDB was closed")
	}
}

func TestCheckDatabaseProbesReadAndWriteHandles(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("open test store: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})
	if err := st.CheckDatabase(context.Background()); err != nil {
		t.Fatalf("CheckDatabase on healthy handles: %v", err)
	}
	if err := st.serverReadDB.Close(); err != nil {
		t.Fatalf("close server read handle: %v", err)
	}
	if err := st.CheckDatabase(context.Background()); err == nil || !strings.Contains(err.Error(), "server read database probe failed") {
		t.Fatalf("CheckDatabase after read handle close = %v, want server read probe error", err)
	}
}

// TestCountURLsAndCountClicks24h covers the empty-database boundary and the
// happy path after inserting rows, including a click older than 24h which
// must not be counted.
func TestCountURLsAndCountClicks24h(t *testing.T) {
	st := newSchemaTestStore(t)

	n, err := st.CountURLs()
	if err != nil {
		t.Fatalf("CountURLs on empty db failed: %v", err)
	}
	if n != 0 {
		t.Fatalf("expected 0 urls, got %d", n)
	}

	c, err := st.CountClicks24h()
	if err != nil {
		t.Fatalf("CountClicks24h on empty db failed: %v", err)
	}
	if c != 0 {
		t.Fatalf("expected 0 clicks, got %d", c)
	}

	res, err := st.UsersDB.Exec(
		`INSERT INTO urls (short_code, long_url) VALUES ('abc123', 'https://caslink.test')`,
	)
	if err != nil {
		t.Fatalf("insert url failed: %v", err)
	}
	urlID, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("LastInsertId failed: %v", err)
	}

	n, err = st.CountURLs()
	if err != nil {
		t.Fatalf("CountURLs failed: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected 1 url, got %d", n)
	}

	// Recent click — must be counted.
	if _, err := st.UsersDB.Exec(
		`INSERT INTO clicks (url_id, clicked_at) VALUES (?, datetime('now'))`, urlID,
	); err != nil {
		t.Fatalf("insert recent click failed: %v", err)
	}
	// Stale click (2 days old) — must not be counted.
	if _, err := st.UsersDB.Exec(
		`INSERT INTO clicks (url_id, clicked_at) VALUES (?, datetime('now', '-2 days'))`, urlID,
	); err != nil {
		t.Fatalf("insert stale click failed: %v", err)
	}

	c, err = st.CountClicks24h()
	if err != nil {
		t.Fatalf("CountClicks24h failed: %v", err)
	}
	if c != 1 {
		t.Fatalf("expected 1 click in the last 24h, got %d", c)
	}
}

// TestStatsReturnsCountsAndConnectionInfo covers Stats' happy path and
// verifies it degrades to zero (rather than erroring) for tables that are
// legitimately empty.
func TestStatsReturnsCountsAndConnectionInfo(t *testing.T) {
	st := newSchemaTestStore(t)

	if _, err := st.UsersDB.Exec(
		`INSERT INTO urls (short_code, long_url) VALUES ('x1', 'https://a.invalid')`,
	); err != nil {
		t.Fatalf("insert url failed: %v", err)
	}
	if _, err := st.UsersDB.Exec(
		`INSERT INTO admins (username, email, password_hash) VALUES ('root', 'root@caslink.test', 'hash')`,
	); err != nil {
		t.Fatalf("insert admin failed: %v", err)
	}

	stats, err := st.Stats()
	if err != nil {
		t.Fatalf("Stats failed: %v", err)
	}

	if stats["urls"] != 1 {
		t.Errorf("expected urls=1, got %v", stats["urls"])
	}
	if stats["clicks"] != 0 {
		t.Errorf("expected clicks=0, got %v", stats["clicks"])
	}
	if stats["admins"] != 1 {
		t.Errorf("expected admins=1, got %v", stats["admins"])
	}
	if stats["users"] != 0 {
		t.Errorf("expected users=0, got %v", stats["users"])
	}
	if _, ok := stats["server_db_open_conns"]; !ok {
		t.Errorf("expected server_db_open_conns key to be present")
	}
	if _, ok := stats["users_db_open_conns"]; !ok {
		t.Errorf("expected users_db_open_conns key to be present")
	}
}

// TestDBTypeDefaultsToSQLiteWhenDriverUnset covers the zero-value Store
// boundary: DBType must fall back to "sqlite" rather than returning "".
func TestDBTypeDefaultsToSQLiteWhenDriverUnset(t *testing.T) {
	st := &Store{}
	if got := st.DBType(); got != "sqlite" {
		t.Fatalf("expected fallback sqlite, got %q", got)
	}
	if got := st.DBLocality(); got != "local" {
		t.Fatalf("expected fallback local, got %q", got)
	}
}

// TestDBLocalityForRemoteDrivers table-drives every remote driver alias
// through DBLocality to guard against a future alias being added to
// OpenStoreWithConfig's switch without updating DBLocality to match.
func TestDBLocalityForRemoteDrivers(t *testing.T) {
	remoteDrivers := []string{"postgres", "postgresql", "mysql", "mariadb", "sqlserver", "mssql"}
	for _, drv := range remoteDrivers {
		st := &Store{driver: drv}
		if got := st.DBLocality(); got != "remote" {
			t.Errorf("driver %q: expected remote locality, got %q", drv, got)
		}
	}
}

// tableExists reports whether the given table is present in db's sqlite_master.
func tableExists(t *testing.T, db *sql.DB, table string) bool {
	t.Helper()
	var name string
	err := db.QueryRow(
		`SELECT name FROM sqlite_master WHERE type='table' AND name = ?`, table,
	).Scan(&name)
	if err == sql.ErrNoRows {
		return false
	}
	if err != nil {
		t.Fatalf("tableExists query failed for %q: %v", table, err)
	}
	return true
}

// columnExists reports whether the given column is present on table in db,
// via PRAGMA table_info.
func columnExists(t *testing.T, db *sql.DB, table, column string) bool {
	t.Helper()
	rows, err := db.Query(fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		t.Fatalf("PRAGMA table_info(%s) failed: %v", table, err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			t.Errorf("close SQLite table rows: %v", err)
		}
	}()

	for rows.Next() {
		var cid int
		var name, colType string
		var notNull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			t.Fatalf("scan table_info row failed: %v", err)
		}
		if name == column {
			return true
		}
	}
	return false
}

// fileExists reports whether path exists on disk, used to assert on-disk
// side effects of Open/OpenStoreWithConfig/openSQLite.
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
