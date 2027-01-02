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
	if err := st.InitSchema(); err != nil {
		t.Fatalf("InitSchema failed: %v", err)
	}
	return st
}

func TestWriteUsesDriverSpecificDefaultTimeout(t *testing.T) {
	tests := []struct {
		name     string
		driver   string
		degraded bool
		want     time.Duration
		wantDDL  time.Duration
	}{
		{name: "sqlite", driver: "sqlite", want: 10 * time.Second, wantDDL: 5 * time.Minute},
		{name: "empty driver", want: 10 * time.Second, wantDDL: 5 * time.Minute},
		{name: "postgres", driver: "postgres", want: 30 * time.Second, wantDDL: 5 * time.Minute},
		{name: "mysql", driver: "mysql", want: 30 * time.Second, wantDDL: 5 * time.Minute},
		{name: "libsql", driver: "libsql", want: 30 * time.Second, wantDDL: 5 * time.Minute},
		{name: "degraded remote mirror", driver: "postgres", degraded: true, want: 10 * time.Second, wantDDL: 5 * time.Minute},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			st := &Store{driver: test.driver}
			if test.degraded {
				st.degraded.Store(true)
			}
			got := st.defaultWriteTimeout()
			if got != test.want {
				t.Fatalf("default write timeout = %s, want %s", got, test.want)
			}
			if got := st.schemaWriteTimeout(); got != test.wantDDL {
				t.Fatalf("schema write timeout = %s, want %s", got, test.wantDDL)
			}
		})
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
		"config", "config_meta", "srv_config_meta", "srv_secrets", "admin_sessions", "rate_limits", "audit_log", "security_allowlist",
		"scheduler_tasks", "scheduler_history", "backups",
	}
	for _, table := range serverTables {
		if !tableExists(t, st.serverWriteDB, table) {
			t.Errorf("expected table %q to exist in server.db", table)
		}
	}

	usersTables := []string{
		"admins", "users", "urls", "clicks", "click_daily_stats", "qr_codes", "tokens", "revoked_tokens", "server_config",
		"organizations", "org_members", "custom_domains",
		"custom_domain_audit", "password_resets", "email_verifications", "user_activations",
		"user_consents", "privacy_requests", "privacy_cleanup_outbox", "privacy_subjects", "user_activity", "user_api_daily_counts", "user_reauthentication_proofs",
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

func TestSecurityAllowlistUsesSharedServerListNameInRemoteMode(t *testing.T) {
	local := NewTestStore(nil)
	if got := local.SecurityAllowlistTable(); got != "security_allowlist" {
		t.Fatalf("local allowlist table = %q, want security_allowlist", got)
	}
	remote := NewTestClusterStore(nil, "postgres", "redis", nil)
	if got := remote.SecurityAllowlistTable(); got != "srv_security_allowlist" {
		t.Fatalf("remote allowlist table = %q, want srv_security_allowlist", got)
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

func TestInitSchemaIsIdempotent(t *testing.T) {
	st := newSchemaTestStore(t)

	for i := 0; i < 3; i++ {
		if err := st.InitSchema(); err != nil {
			t.Fatalf("InitSchema run %d failed: %v", i+1, err)
		}
	}
}

func TestInitSchemaDoesNotRecordVersionForExistingUnversionedDatabase(t *testing.T) {
	db, err := sql.Open("sqlite", fmt.Sprintf("file:%s?mode=memory&cache=shared&_fk=1", t.Name()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	if _, err := db.Exec(`CREATE TABLE admins (id INTEGER PRIMARY KEY, source TEXT NOT NULL DEFAULT 'local', external_id TEXT)`); err != nil {
		t.Fatal(err)
	}
	st := NewTestStore(db)
	if err := st.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	var count int
	if err := st.serverWriteDB.QueryRow(`SELECT COUNT(*) FROM server_state WHERE key='server.spec_version'`).Scan(&count); err != nil {
		t.Fatalf("read existing database spec version: %v", err)
	}
	if count != 0 {
		t.Fatalf("existing unversioned database gained spec version marker (count=%d)", count)
	}
}

func TestInitSchemaCreatesFinalColumns(t *testing.T) {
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

func TestDBAccessExecContextWithTimeoutBoundsWrite(t *testing.T) {
	st := newSchemaTestStore(t)
	st.usersWriteDB.SetMaxOpenConns(1)
	conn, err := st.usersWriteDB.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := conn.Close(); err != nil {
			t.Errorf("close occupied write connection: %v", err)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	access, ok := st.UsersDB.(*DBAccess)
	if !ok {
		t.Fatal("UsersDB is not the store-owned DBAccess implementation")
	}
	_, err = access.ExecContextWithTimeout(ctx, 50*time.Millisecond, `CREATE TABLE timeout_probe (id INTEGER PRIMARY KEY)`)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ExecContextWithTimeout while its write pool is occupied = %v, want a deadline error", err)
	}
}

func TestCountURLsUsesSimpleReadDeadline(t *testing.T) {
	st := newSchemaTestStore(t)
	st.usersReadDB = st.usersWriteDB
	st.usersReadDB.SetMaxOpenConns(1)
	conn, err := st.usersReadDB.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := conn.Close(); err != nil {
			t.Errorf("close occupied read connection: %v", err)
		}
	}()

	started := time.Now()
	if _, err := st.CountURLs(); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("CountURLs while its read pool is occupied = %v, want a deadline error", err)
	}
	if elapsed := time.Since(started); elapsed > 7*time.Second {
		t.Fatalf("CountURLs returned after %s, want the five-second query deadline", elapsed)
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
