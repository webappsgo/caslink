package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/webappsgo/caslink/src/logger"
	appmetrics "github.com/webappsgo/caslink/src/metrics"
	sqlitedriver "modernc.org/sqlite"
)

// queryTimeout is the per-statement deadline applied to all schema DDL operations.
const queryTimeout = 30 * time.Second

// Store represents the dual database system
type Store struct {
	// ServerDB exposes the server database through role-aware accessors.
	ServerDB DatabaseAccess
	// UsersDB exposes the users database through role-aware accessors.
	UsersDB        DatabaseAccess
	serverWriteDB  *sql.DB
	usersWriteDB   *sql.DB
	driver         string // normalised driver name: sqlite, postgres, mysql, sqlserver
	Cache          redis.UniversalClient
	cacheFallback  *int32
	auditLogger    *logger.Logger
	cacheType      string
	metrics        []*dbMetricsObserver
	serverReadDB   *sql.DB
	usersReadDB    *sql.DB
	serverLockDB   *sql.DB
	rotationHealth *rotationHealthState
	replication    *ReplicationService
}

type rotationHealthState struct {
	mu    sync.RWMutex
	check func(context.Context) error
}

var rotationHealthInitMu sync.Mutex

func (s *Store) rotationHealthState() *rotationHealthState {
	if s == nil {
		return nil
	}
	rotationHealthInitMu.Lock()
	defer rotationHealthInitMu.Unlock()
	if s.rotationHealth == nil {
		s.rotationHealth = &rotationHealthState{}
	}
	return s.rotationHealth
}

// SetSecretRotationHealthCheck installs the cluster quorum check used by every
// app_secrets rotation while its database lock is held.
func (s *Store) SetSecretRotationHealthCheck(check func(context.Context) error) {
	state := s.rotationHealthState()
	if state == nil {
		return
	}
	state.mu.Lock()
	state.check = check
	state.mu.Unlock()
}

func (s *Store) checkSecretRotationHealth(ctx context.Context) error {
	if s == nil || !s.ClusterEnabled() {
		return nil
	}
	state := s.rotationHealthState()
	state.mu.RLock()
	check := state.check
	state.mu.RUnlock()
	if check == nil {
		return errors.New("cluster secret rotation health check is unavailable")
	}
	return check(ctx)
}

// SetCacheFallback records when local rate-limit counters are serving because
// the configured shared cache is unavailable.
func (s *Store) SetCacheFallback(fallback bool) {
	if s == nil {
		return
	}
	if s.cacheFallback != nil {
		value := int32(0)
		if fallback {
			value = 1
		}
		atomic.StoreInt32(s.cacheFallback, value)
	}
}

// CacheFallback reports whether local rate-limit counters are serving as the
// fallback for an unavailable configured cache.
func (s *Store) CacheFallback() bool {
	if s == nil {
		return false
	}
	return s.cacheFallback != nil && atomic.LoadInt32(s.cacheFallback) == 1
}

// SetAuditLogger binds the authoritative append-only audit file to this store.
func (s *Store) SetAuditLogger(appLogger *logger.Logger) {
	s.auditLogger = appLogger
}

// AuditLogger returns the authoritative audit writer used by the store's audit services.
func (s *Store) AuditLogger() *logger.Logger {
	return s.auditLogger
}

// ServerUsersShareDatabase reports whether both roles target the same database handle.
func (s *Store) ServerUsersShareDatabase() bool {
	return s != nil && s.serverWriteDB != nil && s.serverWriteDB == s.usersWriteDB
}

// DBRole selects one of the application's independent database files/roles.
type DBRole string

const (
	ServerRole DBRole = "server"
	UsersRole  DBRole = "users"
)

// ReadQuerier exposes read operations without exposing a database handle.
type ReadQuerier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// DBAccess routes reads and writes to the role's correct store-owned handles.
type DBAccess struct {
	store *Store
	role  DBRole
}

// DatabaseAccess is the compatibility surface shared by role handles and test databases.
type DatabaseAccess interface {
	Exec(string, ...any) (sql.Result, error)
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	Query(string, ...any) (*sql.Rows, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRow(string, ...any) *sql.Row
	QueryRowContext(context.Context, string, ...any) *sql.Row
	Ping() error
	PingContext(context.Context) error
	Stats() sql.DBStats
	Driver() driver.Driver
	Close() error
}

func (d *DBAccess) ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error) {
	var result sql.Result
	err := d.store.Write(ctx, d.role, func(tx *sql.Tx) error { var err error; result, err = tx.ExecContext(ctx, q, args...); return err })
	return result, err
}
func (d *DBAccess) Exec(q string, args ...any) (sql.Result, error) {
	return d.ExecContext(context.Background(), q, args...)
}
func (d *DBAccess) QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	return d.store.reader(d.role).QueryContext(ctx, q, args...)
}
func (d *DBAccess) Query(q string, args ...any) (*sql.Rows, error) {
	return d.QueryContext(context.Background(), q, args...)
}
func (d *DBAccess) QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row {
	return d.store.reader(d.role).QueryRowContext(ctx, q, args...)
}
func (d *DBAccess) QueryRow(q string, args ...any) *sql.Row {
	return d.QueryRowContext(context.Background(), q, args...)
}
func (d *DBAccess) Ping() error { return d.store.writer(d.role).Ping() }
func (d *DBAccess) PingContext(ctx context.Context) error {
	return d.store.writer(d.role).PingContext(ctx)
}
func (d *DBAccess) Stats() sql.DBStats {
	writeStats := d.store.writer(d.role).Stats()
	readDB := d.store.reader(d.role)
	if readDB == nil || readDB == d.store.writer(d.role) {
		return writeStats
	}
	readStats := readDB.Stats()
	writeStats.MaxOpenConnections += readStats.MaxOpenConnections
	writeStats.OpenConnections += readStats.OpenConnections
	writeStats.InUse += readStats.InUse
	writeStats.Idle += readStats.Idle
	writeStats.WaitCount += readStats.WaitCount
	writeStats.WaitDuration += readStats.WaitDuration
	writeStats.MaxIdleClosed += readStats.MaxIdleClosed
	writeStats.MaxIdleTimeClosed += readStats.MaxIdleTimeClosed
	writeStats.MaxLifetimeClosed += readStats.MaxLifetimeClosed
	return writeStats
}
func (d *DBAccess) Driver() driver.Driver { return d.store.writer(d.role).Driver() }
func (d *DBAccess) Close() error          { return d.store.writer(d.role).Close() }

func (s *Store) reader(role DBRole) *sql.DB {
	if s == nil {
		return nil
	}
	switch role {
	case ServerRole:
		if s.serverReadDB != nil {
			return s.serverReadDB
		}
		if s.serverWriteDB != nil {
			return s.serverWriteDB
		}
		if raw, ok := s.ServerDB.(*sql.DB); ok {
			return raw
		}
	case UsersRole:
		if s.usersReadDB != nil {
			return s.usersReadDB
		}
		if s.usersWriteDB != nil {
			return s.usersWriteDB
		}
		if raw, ok := s.UsersDB.(*sql.DB); ok {
			return raw
		}
	default:
		return nil
	}
	return nil
}

func (s *Store) writer(role DBRole) *sql.DB {
	if s == nil {
		return nil
	}
	switch role {
	case ServerRole:
		if s.serverWriteDB != nil {
			return s.serverWriteDB
		}
		if raw, ok := s.ServerDB.(*sql.DB); ok {
			return raw
		}
	case UsersRole:
		if s.usersWriteDB != nil {
			return s.usersWriteDB
		}
		if raw, ok := s.UsersDB.(*sql.DB); ok {
			return raw
		}
	}
	return nil
}

// Read executes fn using the selected role's read-only SQLite pool.
func (s *Store) Read(ctx context.Context, role DBRole, fn func(ReadQuerier) error) error {
	db := s.reader(role)
	if db == nil {
		return fmt.Errorf("database role %q is unavailable", role)
	}
	return fn(db)
}

func (s *Store) ReadServer(ctx context.Context, fn func(ReadQuerier) error) error {
	return s.Read(ctx, ServerRole, fn)
}

func (s *Store) ReadUsers(ctx context.Context, fn func(ReadQuerier) error) error {
	return s.Read(ctx, UsersRole, fn)
}

// Write runs fn in one immediate write transaction and retries SQLite busy errors.
func (s *Store) Write(ctx context.Context, role DBRole, fn func(*sql.Tx) error) error {
	return s.WriteWithOptions(ctx, role, 10*time.Second, nil, fn)
}

func (s *Store) WriteWithTimeout(ctx context.Context, role DBRole, timeout time.Duration, fn func(*sql.Tx) error) error {
	return s.WriteWithOptions(ctx, role, timeout, nil, fn)
}

func (s *Store) WriteWithOptions(ctx context.Context, role DBRole, timeout time.Duration, opts *sql.TxOptions, fn func(*sql.Tx) error) error {
	db := s.writer(role)
	if db == nil {
		return fmt.Errorf("database role %q is unavailable", role)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		waitStarted := time.Now()
		tx, beginErr := db.BeginTx(ctx, opts)
		s.recordWriteWait(role, time.Since(waitStarted), 3)
		err = beginErr
		if err == nil {
			err = fn(tx)
			if err == nil {
				err = tx.Commit()
			} else {
				_ = tx.Rollback()
			}
			if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, sql.ErrTxDone) {
				err = ctxErr
			}
		}
		if !s.isBusy(err) {
			break
		}
		if m := s.metricsFor(role); m != nil {
			if app := m.metrics.Load(); app != nil {
				app.DBBusyTotal.Inc()
			}
		}
		if attempt == 4 {
			break
		}
		backoff := time.Duration(25*(1<<attempt))*time.Millisecond + time.Duration(rand.Intn(25))*time.Millisecond
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			err = ctx.Err()
			attempt = 5
		}
	}
	return err
}

func (s *Store) WriteServer(ctx context.Context, fn func(*sql.Tx) error) error {
	return s.Write(ctx, ServerRole, fn)
}

func (s *Store) WriteUsers(ctx context.Context, fn func(*sql.Tx) error) error {
	return s.Write(ctx, UsersRole, fn)
}

func (s *Store) recordWriteWait(role DBRole, wait time.Duration, callerSkip int) {
	if observer := s.metricsFor(role); observer != nil {
		if app := observer.metrics.Load(); app != nil {
			app.DBWriteWaitSeconds.Observe(wait.Seconds())
		}
	}
	if wait > time.Second {
		_, file, line, _ := runtime.Caller(callerSkip)
		slog.Warn("db.busy", "wait_ms", wait.Milliseconds(), "caller", fmt.Sprintf("%s:%d", file, line))
	}
}

func (s *Store) metricsFor(role DBRole) *dbMetricsObserver {
	for _, observer := range s.metrics {
		if observer.role == string(role) {
			return observer
		}
	}
	return nil
}

func isSQLiteBusy(err error) bool {
	if err == nil {
		return false
	}
	var sqliteErr *sqlitedriver.Error
	if errors.As(err, &sqliteErr) {
		code := sqliteErr.Code()
		return code == 5 || code == 6 || code&0xff == 5 || code&0xff == 6
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "database is locked") || strings.Contains(message, "database is busy") || strings.Contains(message, "sqlite_busy") || strings.Contains(message, "sqlite_locked")
}

func (s *Store) isBusy(err error) bool {
	if s == nil {
		return false
	}
	switch strings.ToLower(s.driver) {
	case "", "sqlite", "sqlite2", "sqlite3":
		return isSQLiteBusy(err)
	default:
		return false
	}
}

// SetMetrics attaches the shared application metrics registry to both SQL
// roles so queries issued by the entire server are observed at the driver edge.
func (s *Store) SetMetrics(metrics *appmetrics.Metrics) {
	for _, observer := range s.metrics {
		observer.metrics.Store(metrics)
	}
}

var createIndexStatementPattern = regexp.MustCompile(`(?i)^\s*CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-z_][a-z0-9_]*)\s+ON\s+([a-z_][a-z0-9_]*)`)
var addColumnStatementPattern = regexp.MustCompile(`(?i)^\s*ALTER\s+TABLE\s+([a-z_][a-z0-9_]*)\s+ADD\s+COLUMN\s+([a-z_][a-z0-9_]*)\b`)
var schemaIdentifierPattern = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)

// execSchemaStatement makes MySQL's CREATE INDEX operation idempotent, since
// that dialect does not support CREATE INDEX IF NOT EXISTS.
func (s *Store) execSchemaStatement(ctx context.Context, db *sql.DB, query string) (sql.Result, error) {
	if match := addColumnStatementPattern.FindStringSubmatch(query); len(match) == 3 {
		exists, err := s.schemaColumnExists(ctx, db, match[1], match[2])
		if err != nil {
			return nil, err
		}
		if exists {
			return nil, nil
		}
	}
	if s.driver == "mysql" || s.driver == "mariadb" {
		if match := createIndexStatementPattern.FindStringSubmatch(query); len(match) == 3 {
			driver, ok := db.Driver().(rebindingDriver)
			if !ok {
				return nil, fmt.Errorf("MySQL schema driver does not support role prefixes")
			}
			name := driver.prefix + match[1]
			table := driver.prefix + match[2]
			var count int
			if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ?`, table, name).Scan(&count); err != nil {
				return nil, err
			}
			if count > 0 {
				return nil, nil
			}
		}
	}
	role := UsersRole
	if db == s.writer(ServerRole) {
		role = ServerRole
	}
	var result sql.Result
	err := s.Write(ctx, role, func(tx *sql.Tx) error {
		var err error
		result, err = tx.ExecContext(ctx, query)
		return err
	})
	return result, err
}

// ExecSchemaStatement applies the store's dialect-aware idempotent DDL path.
func (s *Store) ExecSchemaStatement(ctx context.Context, db DatabaseAccess, query string) (sql.Result, error) {
	rawDB := s.rawDB(db)
	if rawDB == nil {
		return nil, fmt.Errorf("schema database handle is unavailable")
	}
	return s.execSchemaStatement(ctx, rawDB, query)
}

// EnsureColumn adds a column only when metadata confirms that it is absent.
func (s *Store) EnsureColumn(ctx context.Context, db DatabaseAccess, table, column, definition string) error {
	if !schemaIdentifierPattern.MatchString(table) || !schemaIdentifierPattern.MatchString(column) {
		return fmt.Errorf("schema table and column names must be simple identifiers")
	}
	query := "ALTER TABLE " + table + " ADD COLUMN " + column + " " + definition
	rawDB := s.rawDB(db)
	if rawDB == nil {
		return fmt.Errorf("schema database handle is unavailable")
	}
	_, err := s.execSchemaStatement(ctx, rawDB, query)
	return err
}

func (s *Store) rawDB(db DatabaseAccess) *sql.DB {
	if access, ok := db.(*DBAccess); ok {
		return s.writer(access.role)
	}
	if raw, ok := db.(*sql.DB); ok {
		return raw
	}
	return nil
}

func (s *Store) schemaColumnExists(ctx context.Context, db *sql.DB, table, column string) (bool, error) {
	prefix := ""
	if driver, ok := db.Driver().(rebindingDriver); ok {
		prefix = driver.prefix
	} else if s.driver == "libsql" {
		switch db {
		case s.serverWriteDB:
			prefix = "srv_"
		case s.usersWriteDB:
			prefix = "usr_"
		}
	}
	table = prefix + table
	switch s.driver {
	case "sqlite", "sqlite2", "sqlite3", "libsql", "turso", "":
		rows, err := db.QueryContext(ctx, `PRAGMA table_info("`+strings.ReplaceAll(table, `"`, `""`)+`")`)
		if err != nil {
			return false, err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var cid, notnull, primary int
			var name, kind string
			var defaultValue sql.NullString
			if err := rows.Scan(&cid, &name, &kind, &notnull, &defaultValue, &primary); err != nil {
				return false, err
			}
			if strings.EqualFold(name, column) {
				return true, nil
			}
		}
		return false, rows.Err()
	case "postgres", "postgresql":
		var exists bool
		err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ? AND column_name = ?)`, table, column).Scan(&exists)
		return exists, err
	case "mysql", "mariadb":
		var count int
		err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?`, table, column).Scan(&count)
		return count > 0, err
	case "sqlserver", "mssql":
		var exists bool
		err := db.QueryRowContext(ctx, `SELECT CASE WHEN COL_LENGTH(?, ?) IS NULL THEN 0 ELSE 1 END`, table, column).Scan(&exists)
		return exists, err
	default:
		return false, fmt.Errorf("unsupported schema metadata driver %q", s.driver)
	}
}

// Open opens both databases using SQLite (default, backward-compatible entry point).
// Use OpenStoreWithConfig for other database drivers.
func Open(dataDir string) (*Store, error) {
	return OpenStoreWithConfig("sqlite", "", 0, "", "", "", "", dataDir)
}

// NewTestStore creates a Store from a pre-opened *sql.DB, using it for both
// ServerDB and UsersDB. Intended for unit tests only; do not use in production.
func NewTestStore(db *sql.DB) *Store {
	s := &Store{
		serverWriteDB: db,
		usersWriteDB:  db,
		driver:        "sqlite",
		cacheType:     "memory",
		cacheFallback: new(int32),
	}
	s.ServerDB = &DBAccess{store: s, role: ServerRole}
	s.UsersDB = &DBAccess{store: s, role: UsersRole}
	return s
}

// NewTestStoreWithDatabases creates a test store with separate server and user
// databases to exercise the production database-role boundary.
func NewTestStoreWithDatabases(serverDB, usersDB *sql.DB) *Store {
	s := &Store{
		serverReadDB:  serverDB,
		serverWriteDB: serverDB,
		usersReadDB:   usersDB,
		usersWriteDB:  usersDB,
		driver:        "sqlite",
		cacheType:     "memory",
		cacheFallback: new(int32),
	}
	s.ServerDB = &DBAccess{store: s, role: ServerRole}
	s.UsersDB = &DBAccess{store: s, role: UsersRole}
	return s
}

// NewTestClusterStore creates a Store with explicit cluster metadata for
// exercising shared-database behavior against a test database. The supplied
// cache client is only checked for presence by ClusterEnabled; tests should
// provide a client that does not require a live cache server.
func NewTestClusterStore(db *sql.DB, driver, cacheType string, cache redis.UniversalClient) *Store {
	s := &Store{
		serverWriteDB: db,
		usersWriteDB:  db,
		driver:        strings.ToLower(strings.TrimSpace(driver)),
		cacheType:     strings.ToLower(strings.TrimSpace(cacheType)),
		cacheFallback: new(int32),
		Cache:         cache,
	}
	s.ServerDB = &DBAccess{store: s, role: ServerRole}
	s.UsersDB = &DBAccess{store: s, role: UsersRole}
	return s
}

// NewTestClusterStoreFromStore copies an existing test store and adds cluster
// metadata without discarding its role-aware database handles.
func NewTestClusterStoreFromStore(base *Store, driver, cacheType string, cache redis.UniversalClient) *Store {
	if base == nil {
		return nil
	}
	base.rotationHealthState()
	cluster := *base
	cluster.driver = strings.ToLower(strings.TrimSpace(driver))
	cluster.cacheType = strings.ToLower(strings.TrimSpace(cacheType))
	cluster.Cache = cache
	return &cluster
}

// Close closes both databases
func (s *Store) Close() error {
	var err1, err2 error
	if s.replication != nil {
		if err := s.replication.Close(); err != nil {
			err1 = err
		}
	}

	if s.serverReadDB != nil && s.serverWriteDB != nil {
		if _, err := s.serverWriteDB.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
			err1 = err
		}
	}
	if s.usersReadDB != nil && s.usersWriteDB != nil {
		if _, err := s.usersWriteDB.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil && err2 == nil {
			err2 = err
		}
	}
	if s.serverReadDB != nil {
		if err := s.serverReadDB.Close(); err1 == nil {
			err1 = err
		}
	}
	if s.serverLockDB != nil {
		if err := s.serverLockDB.Close(); err1 == nil {
			err1 = err
		}
	}
	if s.serverWriteDB == nil {
		if raw, ok := s.ServerDB.(*sql.DB); ok {
			if err := raw.Close(); err1 == nil {
				err1 = err
			}
		}
	}
	if s.serverWriteDB != nil {
		if err := s.serverWriteDB.Close(); err1 == nil {
			err1 = err
		}
	}
	if s.usersReadDB != nil {
		if err := s.usersReadDB.Close(); err2 == nil {
			err2 = err
		}
	}
	if s.usersWriteDB == nil {
		if raw, ok := s.UsersDB.(*sql.DB); ok {
			if err := raw.Close(); err2 == nil {
				err2 = err
			}
		}
	}
	if s.usersWriteDB != nil {
		if err := s.usersWriteDB.Close(); err2 == nil {
			err2 = err
		}
	}
	if s.Cache != nil {
		if err := s.Cache.Close(); err1 == nil && err != nil {
			err1 = err
		}
	}

	if err1 != nil {
		return err1
	}
	return err2
}

// ClusterEnabled reports whether the configured database driver can be shared
// by multiple server instances. SQLite remains a standalone deployment.
func (s *Store) ClusterEnabled() bool {
	if s == nil || s.Cache == nil || (s.cacheType != "valkey" && s.cacheType != "redis") {
		return false
	}
	switch s.driver {
	case "postgres", "postgresql", "mysql", "mariadb", "sqlserver", "mssql":
		return true
	default:
		return false
	}
}

// DriverName returns the normalized database driver name.
func (s *Store) DriverName() string {
	if s == nil {
		return ""
	}
	return s.driver
}

// CacheType returns the configured cache backend name.
func (s *Store) CacheType() string {
	if s == nil {
		return ""
	}
	return s.cacheType
}

// UsesSeparateSQLiteDatabases reports whether server and user records are
// backed by distinct SQLite files.
func (s *Store) UsesSeparateSQLiteDatabases() bool {
	return s != nil && s.driver == "sqlite" && s.serverWriteDB != nil && s.usersWriteDB != nil && s.serverWriteDB != s.usersWriteDB
}

// InitSchema initializes database schemas using CREATE TABLE IF NOT EXISTS
func (s *Store) InitSchema() error {
	var ctx context.Context
	var cancel context.CancelFunc
	var err error
	// Initialize server.db schema
	if err := s.initServerSchema(); err != nil {
		return fmt.Errorf("server.db schema init failed: %w", err)
	}
	if s.usesRemoteClusterDatabase() {
		ctx, cancel = context.WithTimeout(context.Background(), queryTimeout)
		err := s.EnsureColumn(ctx, s.serverWriteDB, "srv_cluster_join_tokens", "hostname", "TEXT NOT NULL DEFAULT ''")
		cancel()
		if err != nil {
			return fmt.Errorf("failed to add srv_cluster_join_tokens.hostname: %w", err)
		}
		ctx, cancel = context.WithTimeout(context.Background(), queryTimeout)
		err = s.EnsureColumn(ctx, s.serverWriteDB, "srv_nodes", "uptime_seconds", "BIGINT NOT NULL DEFAULT 0")
		cancel()
		if err != nil {
			return fmt.Errorf("failed to add srv_nodes.uptime_seconds: %w", err)
		}
		ctx, cancel = context.WithTimeout(context.Background(), queryTimeout)
		err = s.EnsureColumn(ctx, s.serverWriteDB, "srv_cluster_join_tokens", "created_on", "TEXT NOT NULL DEFAULT ''")
		cancel()
		if err != nil {
			return fmt.Errorf("failed to add srv_cluster_join_tokens.created_on: %w", err)
		}
	}

	// Initialize users.db schema
	if err := s.initUsersSchema(); err != nil {
		return fmt.Errorf("users.db schema init failed: %w", err)
	}
	if err := s.migrateAuditLogToServer(context.Background()); err != nil {
		return fmt.Errorf("audit log storage migration failed: %w", err)
	}
	if err := s.migrateAuditMirrorSchema(context.Background()); err != nil {
		return fmt.Errorf("audit log schema migration failed: %w", err)
	}
	if err := s.migrateOwnedURLTables(context.Background()); err != nil {
		return fmt.Errorf("user-owned URL storage migration failed: %w", err)
	}
	if err := s.migrateLegacyOrgTokens(context.Background()); err != nil {
		return fmt.Errorf("organization token migration failed: %w", err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), queryTimeout)
	err = s.EnsureColumn(ctx, s.UsersDB, "invites", "username", "TEXT NOT NULL DEFAULT ''")
	cancel()
	if err != nil {
		return fmt.Errorf("failed to add invites.username: %w", err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), queryTimeout)
	_, err = s.UsersDB.ExecContext(ctx, `UPDATE invites SET max_uses = 1 WHERE kind IN (?, ?, ?) AND max_uses != 1`, "user_registration", "org_membership", "org_creation")
	cancel()
	if err != nil {
		return fmt.Errorf("failed to enforce single-use account invites: %w", err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), queryTimeout)
	_, err = s.UsersDB.ExecContext(ctx, `UPDATE invites SET revoked = 1 WHERE kind = ? AND username = '' AND revoked = 0`, "user_registration")
	cancel()
	if err != nil {
		return fmt.Errorf("failed to revoke unbound user invites: %w", err)
	}

	return nil
}

func (s *Store) usesRemoteClusterDatabase() bool {
	if s == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(s.driver)) {
	case "postgres", "postgresql", "mysql", "mariadb", "sqlserver", "mssql":
		return true
	default:
		return false
	}
}

func (s *Store) migrateAuditLogToServer(ctx context.Context) error {
	if s.serverWriteDB == nil || s.usersWriteDB == nil || s.serverWriteDB == s.usersWriteDB {
		return nil
	}
	hasAction, err := s.schemaColumnExists(ctx, s.writer(UsersRole), "audit_log", "action")
	if err != nil || !hasAction {
		return err
	}
	hasSource, err := s.schemaColumnExists(ctx, s.writer(UsersRole), "audit_log", "source")
	if err != nil {
		return err
	}
	sourceColumn := "'api'"
	if hasSource {
		sourceColumn = "source"
	}
	rows, err := s.UsersDB.QueryContext(ctx, `SELECT id, user_id, user_type, action, resource, details, ip_address, user_agent, created_at, `+sourceColumn+` FROM audit_log ORDER BY id`)
	if err != nil {
		return fmt.Errorf("read legacy users.db audit rows: %w", err)
	}
	for rows.Next() {
		var id int64
		var userID sql.NullInt64
		var userType, action, resource, details, ipAddress, userAgent, source sql.NullString
		var createdAt any
		if err := rows.Scan(&id, &userID, &userType, &action, &resource, &details, &ipAddress, &userAgent, &createdAt, &source); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan legacy users.db audit row: %w", err)
		}
		var existing int
		err := s.ServerDB.QueryRowContext(ctx, `SELECT 1 FROM audit_log WHERE id=?`, id).Scan(&existing)
		if err != nil && err != sql.ErrNoRows {
			_ = rows.Close()
			return fmt.Errorf("check migrated audit row %d: %w", id, err)
		}
		if err == sql.ErrNoRows {
			timestamp := auditTimestamp(createdAt)
			actorType, actorID := auditActor(userID, userType)
			targetType, targetID := auditTarget(nullableStringValue(resource))
			payload := auditDetails(nullableStringValue(details), nullableStringValue(userAgent), source.String)
			if _, err := s.ServerDB.ExecContext(ctx,
				`INSERT INTO audit_log (id, timestamp, level, category, action, actor_type, actor_id, actor_ip, target_type, target_id, details, success) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				id, timestamp, "info", auditCategory(action.String), action.String, actorType, actorID, nullableStringValue(ipAddress), targetType, targetID, payload, auditSuccess(action.String),
			); err != nil {
				_ = rows.Close()
				return fmt.Errorf("copy legacy audit row %d: %w", id, err)
			}
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate legacy users.db audit rows: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close legacy audit rows: %w", err)
	}
	if _, err := s.UsersDB.ExecContext(ctx, `DROP TABLE IF EXISTS audit_log`); err != nil {
		return fmt.Errorf("drop legacy users.db audit table: %w", err)
	}
	return nil
}

func (s *Store) migrateAuditMirrorSchema(ctx context.Context) error {
	if s.serverWriteDB == nil || s.driver != "sqlite" {
		return nil
	}
	legacy, err := s.schemaColumnExists(ctx, s.serverWriteDB, "audit_log", "user_id")
	if err != nil || !legacy {
		return err
	}
	rows, err := s.serverWriteDB.QueryContext(ctx, `SELECT id, user_id, user_type, action, resource, details, ip_address, user_agent, created_at, source FROM audit_log ORDER BY id`)
	if err != nil {
		return fmt.Errorf("read legacy server audit rows: %w", err)
	}
	type row struct {
		id                                                     int64
		userID                                                 sql.NullInt64
		userType, action, resource, details, ip, agent, source sql.NullString
		createdAt                                              any
	}
	var records []row
	for rows.Next() {
		var item row
		if err := rows.Scan(&item.id, &item.userID, &item.userType, &item.action, &item.resource, &item.details, &item.ip, &item.agent, &item.createdAt, &item.source); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan legacy server audit row: %w", err)
		}
		records = append(records, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate legacy server audit rows: %w", err)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	tx, err := s.serverWriteDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin audit schema migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `CREATE TABLE audit_log_v2 (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		level TEXT NOT NULL DEFAULT 'info',
		category TEXT NOT NULL,
		action TEXT NOT NULL,
		actor_type TEXT,
		actor_id TEXT,
		actor_ip TEXT,
		target_type TEXT,
		target_id TEXT,
		details TEXT,
		success INTEGER NOT NULL DEFAULT 1
	)`); err != nil {
		return fmt.Errorf("create canonical audit table: %w", err)
	}
	for _, item := range records {
		actorType, actorID := auditActor(item.userID, item.userType)
		targetType, targetID := auditTarget(nullableStringValue(item.resource))
		if _, err := tx.ExecContext(ctx, `INSERT INTO audit_log_v2 (id,timestamp,level,category,action,actor_type,actor_id,actor_ip,target_type,target_id,details,success) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
			item.id, auditTimestamp(item.createdAt), "info", auditCategory(item.action.String), item.action.String, actorType, actorID,
			nullableStringValue(item.ip), targetType, targetID, auditDetails(nullableStringValue(item.details), nullableStringValue(item.agent), item.source.String), auditSuccess(item.action.String)); err != nil {
			return fmt.Errorf("copy audit row %d into canonical table: %w", item.id, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE audit_log`); err != nil {
		return fmt.Errorf("drop legacy audit table: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `ALTER TABLE audit_log_v2 RENAME TO audit_log`); err != nil {
		return fmt.Errorf("rename canonical audit table: %w", err)
	}
	for _, query := range []string{
		`CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_category ON audit_log(category)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor_type, actor_id)`,
	} {
		if _, err := tx.ExecContext(ctx, query); err != nil {
			return fmt.Errorf("create canonical audit index: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit audit schema migration: %w", err)
	}
	return nil
}

func auditTimestamp(value any) int64 {
	switch timestamp := value.(type) {
	case time.Time:
		return timestamp.UTC().Unix()
	case int64:
		return timestamp
	case string:
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05", "2006-01-02T15:04:05Z07:00"} {
			if parsed, err := time.Parse(layout, timestamp); err == nil {
				return parsed.UTC().Unix()
			}
		}
	}
	return time.Now().UTC().Unix()
}

func auditActor(userID sql.NullInt64, userType sql.NullString) (string, string) {
	typeName := strings.ToLower(strings.TrimSpace(userType.String))
	if typeName == "" {
		typeName = "anonymous"
	}
	id := ""
	if userID.Valid {
		id = fmt.Sprint(userID.Int64)
	}
	return typeName, id
}

func auditTarget(resource any) (string, string) {
	value, _ := resource.(string)
	if kind, id, ok := strings.Cut(value, ":"); ok {
		return kind, id
	}
	if value == "" {
		return "", ""
	}
	return "resource", value
}

func auditDetails(details, userAgent any, source string) string {
	value := make(map[string]any)
	if message, ok := details.(string); ok && message != "" {
		value["message"] = message
	}
	if agent, ok := userAgent.(string); ok && agent != "" {
		value["user_agent"] = agent
	}
	if source != "" {
		value["source"] = source
	}
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

func auditCategory(action string) string {
	category, _, _ := strings.Cut(action, ".")
	if category == "" {
		return "system"
	}
	return category
}

func auditSuccess(action string) int {
	if strings.Contains(strings.ToLower(action), "fail") || strings.Contains(strings.ToLower(action), "reject") {
		return 0
	}
	return 1
}

func nullableStringValue(value sql.NullString) any {
	if !value.Valid {
		return nil
	}
	return value.String
}

// initServerSchema initializes server.db tables
func (s *Store) initServerSchema() error {
	queries := []string{
		// Uploads (logos, favicons)
		`CREATE TABLE IF NOT EXISTS uploads (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			filename TEXT NOT NULL,
			content_type TEXT NOT NULL,
			size INTEGER NOT NULL,
			data BLOB NOT NULL,
			uploaded_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS audit_log (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			timestamp INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			level TEXT NOT NULL DEFAULT 'info',
			category TEXT NOT NULL,
			action TEXT NOT NULL,
			actor_type TEXT,
			actor_id TEXT,
			actor_ip TEXT,
			target_type TEXT,
			target_id TEXT,
			details TEXT,
			success INTEGER NOT NULL DEFAULT 1
		)`,

		`CREATE TABLE IF NOT EXISTS learned_origins (
			host TEXT PRIMARY KEY,
			first_seen INTEGER NOT NULL,
			observed_at INTEGER NOT NULL,
			scheme TEXT NOT NULL DEFAULT 'https' CHECK (scheme IN ('http','https')),
			source TEXT NOT NULL DEFAULT 'trusted_proxy'
		)`,
		`CREATE INDEX IF NOT EXISTS idx_learned_origins_observed ON learned_origins(observed_at)`,
	}
	if s.usesRemoteClusterDatabase() {
		queries = append(queries,
			`CREATE TABLE IF NOT EXISTS srv_cluster_join_tokens (
				id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE,
				hostname TEXT NOT NULL DEFAULT '', label TEXT, created_by TEXT,
				created_on TEXT NOT NULL DEFAULT '', created_at DATETIME NOT NULL, expires_at DATETIME NOT NULL,
				used_at DATETIME, used_by TEXT, lockout_until DATETIME
			)`,
			`CREATE TABLE IF NOT EXISTS srv_nodes (
				id TEXT PRIMARY KEY, hostname TEXT NOT NULL, ip_address TEXT NOT NULL DEFAULT '',
				public_url VARCHAR(2048) NOT NULL DEFAULT '', version TEXT NOT NULL DEFAULT '',
				commit_hash TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'healthy',
				joined_at DATETIME NOT NULL, display_name VARCHAR(80) NOT NULL DEFAULT '',
				uptime_seconds BIGINT NOT NULL DEFAULT 0, last_heartbeat DATETIME NOT NULL,
				system_info TEXT NOT NULL DEFAULT '{}',
				installation_secret_version INTEGER NOT NULL DEFAULT 0,
				server_security_encryption_key_version INTEGER NOT NULL DEFAULT 0,
				cookie_signing_key_version INTEGER NOT NULL DEFAULT 0,
				csrf_token_secret_version INTEGER NOT NULL DEFAULT 0,
				learned_origins_version TEXT NOT NULL DEFAULT ''
			)`,
			`CREATE INDEX IF NOT EXISTS srv_idx_nodes_heartbeat ON srv_nodes(last_heartbeat)`,
			`CREATE TABLE IF NOT EXISTS srv_cluster_state (
				key VARCHAR(255) NOT NULL, node_id VARCHAR(255) NOT NULL DEFAULT '',
				value TEXT NOT NULL, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
				PRIMARY KEY (key, node_id)
			)`,
		)
	}

	for _, query := range queries {
		ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
		_, err := s.execSchemaStatement(ctx, s.serverWriteDB, query)
		cancel()
		if err != nil {
			return fmt.Errorf("failed to create table: %w", err)
		}
	}
	// server.db: config KV store (spec PART 5/6)
	serverConfigTables := []string{
		`CREATE TABLE IF NOT EXISTS config (
			key        TEXT PRIMARY KEY,
			value      TEXT NOT NULL,
			revision   BIGINT NOT NULL DEFAULT 1,
			updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			updated_by TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS config_meta (
			id         INTEGER PRIMARY KEY DEFAULT 1,
			version    BIGINT NOT NULL DEFAULT 0,
			updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
		)`,
		`CREATE TABLE IF NOT EXISTS srv_config_meta (
			id         INTEGER PRIMARY KEY CHECK (id = 1),
			version    BIGINT NOT NULL DEFAULT 0,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS replication_sequence (
			id INTEGER PRIMARY KEY, seq BIGINT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS replication_outbox (
			seq BIGINT NOT NULL, idx INTEGER NOT NULL, event_json TEXT NOT NULL,
			PRIMARY KEY(seq,idx)
		)`,
		`CREATE TABLE IF NOT EXISTS replication_ack (
		replica_name TEXT NOT NULL, seq BIGINT NOT NULL, idx INTEGER NOT NULL,
		acked_at TEXT NOT NULL, PRIMARY KEY(replica_name,seq,idx)
		)`,
		`CREATE TABLE IF NOT EXISTS replication_applied (
			id INTEGER PRIMARY KEY, seq BIGINT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS srv_secrets (
			key        TEXT PRIMARY KEY,
			value_enc  TEXT NOT NULL,
			version    BIGINT NOT NULL DEFAULT 1,
			updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_by TEXT NOT NULL
		)`,
		// Admin sessions belong in server.db (spec lines 11984-11992)
		`CREATE TABLE IF NOT EXISTS admin_sessions (
			id          TEXT PRIMARY KEY,
			admin_id    INTEGER NOT NULL,
			ip_address  TEXT NOT NULL DEFAULT '',
			user_agent  TEXT,
			created_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			expires_at  INTEGER NOT NULL,
			last_active INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			must_change_password INTEGER NOT NULL DEFAULT 0,
			auth_source TEXT NOT NULL DEFAULT '',
			source TEXT NOT NULL DEFAULT 'local',
			idp_sid TEXT,
			idp_sub TEXT,
			idp_id_token TEXT,
			auth_method TEXT NOT NULL DEFAULT 'password' CHECK (auth_method IN ('password', 'server_token')),
			saml_name_id TEXT NOT NULL DEFAULT '',
			saml_session_index TEXT NOT NULL DEFAULT ''
		)`,
		// Rate limits belong in server.db (spec lines 7879-7906)
		`CREATE TABLE IF NOT EXISTS rate_limits (
			key          TEXT PRIMARY KEY,
			count        INTEGER NOT NULL DEFAULT 1,
			prev_count   INTEGER NOT NULL DEFAULT 0,
			window_start INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			updated_at   INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
		)`,
		// Scheduler tables belong in server.db (spec lines 7879-7906)
		`CREATE TABLE IF NOT EXISTS scheduler_tasks (
			id          TEXT PRIMARY KEY,
			name        TEXT NOT NULL,
			task_type   TEXT NOT NULL DEFAULT 'global',
			enabled     INTEGER NOT NULL DEFAULT 1,
			schedule    TEXT NOT NULL,
			last_run    INTEGER,
			next_run    INTEGER,
			last_status TEXT,
			last_error  TEXT,
			run_count   INTEGER NOT NULL DEFAULT 0,
			fail_count  INTEGER NOT NULL DEFAULT 0,
			locked_by   TEXT,
			locked_at   INTEGER
		)`,
		`CREATE TABLE IF NOT EXISTS scheduler_history (
			id          INTEGER PRIMARY KEY AUTOINCREMENT,
			task_id     TEXT NOT NULL,
			started_at  INTEGER NOT NULL,
			finished_at INTEGER,
			status      TEXT NOT NULL,
			error       TEXT,
			duration_ms INTEGER
		)`,
		// Backup history belongs in server.db (spec lines 7879-7906)
		`CREATE TABLE IF NOT EXISTS backups (
			id           INTEGER PRIMARY KEY AUTOINCREMENT,
			filename     TEXT NOT NULL,
			size_bytes   INTEGER,
			checksum     TEXT,
			encrypted    INTEGER NOT NULL DEFAULT 0,
			status       TEXT NOT NULL DEFAULT 'pending',
			error        TEXT,
			created_at   INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			completed_at INTEGER
		)`,
		`CREATE TABLE IF NOT EXISTS app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
		`CREATE TABLE IF NOT EXISTS app_secret_revocations (name TEXT NOT NULL, version INTEGER NOT NULL, node_id TEXT NOT NULL, revoked_at TEXT NOT NULL, PRIMARY KEY(name,version,node_id))`,
		`CREATE TABLE IF NOT EXISTS security_reports (
			tracking_id TEXT PRIMARY KEY, id_window BIGINT NOT NULL, severity TEXT NOT NULL,
			component TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'received', body_enc TEXT NOT NULL,
			body_alg TEXT NOT NULL, contact_enc TEXT, credit_pref TEXT NOT NULL DEFAULT 'no',
			credit_name TEXT, researcher_comment TEXT NOT NULL DEFAULT '', disclosure_date TEXT,
			cve_requested BOOLEAN NOT NULL DEFAULT FALSE, cve_id TEXT, token_hash TEXT NOT NULL,
			token_last_used TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, closed_at TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS security_thanks (
			tracking_id TEXT PRIMARY KEY, credit TEXT NOT NULL, severity TEXT NOT NULL, disclosed_on TEXT NOT NULL,
			visible BOOLEAN NOT NULL DEFAULT 1, handle TEXT NOT NULL DEFAULT '', credit_pref TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS security_pgp_key (
			id INTEGER PRIMARY KEY, fingerprint TEXT NOT NULL, created_at TEXT NOT NULL,
			expires_at TEXT NOT NULL, last_rotated_at TEXT, keyservers_published TEXT NOT NULL DEFAULT '[]',
			revoked BOOLEAN NOT NULL DEFAULT FALSE
		)`,
		`CREATE TABLE IF NOT EXISTS security_pgp_export_limits (
			admin_id INTEGER PRIMARY KEY, last_export_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS captcha_challenges (
			id TEXT PRIMARY KEY,
			answer_hash TEXT NOT NULL,
			expires_at DATETIME NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS compliance_breaches (
			id TEXT PRIMARY KEY, status TEXT NOT NULL, severity TEXT NOT NULL, type TEXT NOT NULL,
			summary TEXT NOT NULL, description TEXT NOT NULL, occurred_at TEXT NOT NULL,
			discovered_at TEXT NOT NULL, detected_by TEXT NOT NULL, detection_method TEXT NOT NULL,
			affected_data TEXT NOT NULL, affected_count INTEGER NOT NULL, compliance TEXT NOT NULL DEFAULT '[]', notify_deadline TEXT NOT NULL DEFAULT '', containment TEXT NOT NULL DEFAULT '', root_cause TEXT NOT NULL DEFAULT '', remediation TEXT NOT NULL DEFAULT '',
			contained_at TEXT, notified_at TEXT, resolved_at TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS ssl_renewal_state (
			id TEXT PRIMARY KEY, last_attempt_at TEXT NOT NULL, last_error_code TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS update_check_state (
			id TEXT PRIMARY KEY, channel TEXT NOT NULL, current_version TEXT NOT NULL,
			latest_version TEXT NOT NULL, available INTEGER NOT NULL, checked_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS setup_progress (
			id TEXT PRIMARY KEY, admin_id INTEGER NOT NULL DEFAULT 0,
			account_created INTEGER NOT NULL DEFAULT 0, token_created INTEGER NOT NULL DEFAULT 0,
			token_id INTEGER NOT NULL DEFAULT 0, token_acknowledged INTEGER NOT NULL DEFAULT 0,
			config_saved INTEGER NOT NULL DEFAULT 0, security_saved INTEGER NOT NULL DEFAULT 0,
			services_saved INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS compliance_breach_events (
			id TEXT PRIMARY KEY, breach_id TEXT NOT NULL REFERENCES compliance_breaches(id),
			event TEXT NOT NULL, old_status TEXT NOT NULL DEFAULT '', new_status TEXT NOT NULL DEFAULT '',
			details TEXT NOT NULL DEFAULT '', actor TEXT NOT NULL, created_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_compliance_breach_events_breach ON compliance_breach_events(breach_id, created_at)`,
		`CREATE TABLE IF NOT EXISTS compliance_reports (
			id TEXT PRIMARY KEY, status TEXT NOT NULL, standard TEXT NOT NULL DEFAULT '',
			snapshot TEXT NOT NULL, created_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS breach_notifications (
			breach_id TEXT NOT NULL REFERENCES compliance_breaches(id), user_id INTEGER NOT NULL,
			status TEXT NOT NULL, queued_at TEXT NOT NULL, sent_at TEXT, error TEXT NOT NULL DEFAULT '',
			PRIMARY KEY(breach_id,user_id)
		)`,
	}
	for _, query := range serverConfigTables {
		ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
		_, err := s.execSchemaStatement(ctx, s.serverWriteDB, query)
		cancel()
		if err != nil {
			return fmt.Errorf("failed to create server config table: %w", err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	if err := s.EnsureColumn(ctx, s.serverWriteDB, "config", "revision", "BIGINT NOT NULL DEFAULT 1"); err != nil {
		cancel()
		return fmt.Errorf("failed to add config.revision: %w", err)
	}
	_, err := s.execSchemaStatement(ctx, s.serverWriteDB, `INSERT INTO config_meta (id,version) VALUES (1,0) ON CONFLICT(id) DO NOTHING`)
	cancel()
	if err != nil {
		return fmt.Errorf("failed to initialize config version: %w", err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), queryTimeout)
	_, err = s.execSchemaStatement(ctx, s.serverWriteDB, `INSERT INTO srv_config_meta (id,version) SELECT 1,0 WHERE NOT EXISTS (SELECT 1 FROM srv_config_meta WHERE id=1)`)
	cancel()
	if err != nil {
		return fmt.Errorf("failed to initialize shared config version: %w", err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), queryTimeout)
	_, err = s.execSchemaStatement(ctx, s.serverWriteDB, `INSERT INTO replication_sequence(id,seq) VALUES(1,0) ON CONFLICT(id) DO NOTHING`)
	cancel()
	if err != nil {
		return fmt.Errorf("failed to initialize primary replication sequence: %w", err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), queryTimeout)
	_, migrationErr := s.execSchemaStatement(ctx, s.serverWriteDB, `ALTER TABLE app_secrets ADD COLUMN version INTEGER NOT NULL DEFAULT 1`)
	cancel()
	if migrationErr != nil {
		return fmt.Errorf("failed to add app_secrets.version: %w", migrationErr)
	}
	ctx, cancel = context.WithTimeout(context.Background(), queryTimeout)
	migrationErr = s.EnsureColumn(ctx, s.serverWriteDB, "app_secrets", "updated_at", "TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP")
	cancel()
	if migrationErr != nil {
		return fmt.Errorf("failed to add app_secrets.updated_at: %w", migrationErr)
	}
	ctx, cancel = context.WithTimeout(context.Background(), queryTimeout)
	migrationErr = s.EnsureColumn(ctx, s.serverWriteDB, "admin_sessions", "must_change_password", "INTEGER NOT NULL DEFAULT 0")
	cancel()
	if migrationErr != nil {
		return fmt.Errorf("failed to add admin_sessions.must_change_password: %w", migrationErr)
	}
	for _, column := range []struct{ name, declaration string }{
		{"auth_source", "TEXT NOT NULL DEFAULT ''"},
		{"source", "TEXT NOT NULL DEFAULT 'local'"},
		{"idp_sid", "TEXT"},
		{"idp_sub", "TEXT"},
		{"idp_id_token", "TEXT"},
		{"auth_method", "TEXT NOT NULL DEFAULT 'password'"},
		{"saml_name_id", "TEXT NOT NULL DEFAULT ''"},
		{"saml_session_index", "TEXT NOT NULL DEFAULT ''"},
	} {
		ctx, cancel = context.WithTimeout(context.Background(), queryTimeout)
		migrationErr = s.EnsureColumn(ctx, s.serverWriteDB, "admin_sessions", column.name, column.declaration)
		cancel()
		if migrationErr != nil {
			return fmt.Errorf("failed to add admin_sessions.%s: %w", column.name, migrationErr)
		}
	}
	if _, migrationErr = s.serverWriteDB.ExecContext(context.Background(), `UPDATE admin_sessions SET source=auth_source WHERE auth_source<>'' AND source='local'`); migrationErr != nil {
		return fmt.Errorf("failed to migrate admin session source: %w", migrationErr)
	}
	if _, migrationErr = s.execSchemaStatement(context.Background(), s.serverWriteDB, `CREATE INDEX IF NOT EXISTS idx_admin_sessions_idp ON admin_sessions(source,idp_sid,idp_sub)`); migrationErr != nil {
		return fmt.Errorf("failed to create admin session identity index: %w", migrationErr)
	}
	ctx, cancel = context.WithTimeout(context.Background(), queryTimeout)
	migrationErr = s.EnsureColumn(ctx, s.serverWriteDB, "security_reports", "cve_id", "TEXT")
	cancel()
	if migrationErr != nil {
		return fmt.Errorf("failed to add security_reports.cve_id: %w", migrationErr)
	}
	ctx, cancel = context.WithTimeout(context.Background(), queryTimeout)
	migrationErr = s.EnsureColumn(ctx, s.serverWriteDB, "rate_limits", "prev_count", "INTEGER NOT NULL DEFAULT 0")
	cancel()
	if migrationErr != nil {
		return fmt.Errorf("failed to add rate_limits.prev_count: %w", migrationErr)
	}
	for _, column := range []struct{ name, definition string }{
		{"compliance", "TEXT NOT NULL DEFAULT '[]'"},
		{"notify_deadline", "TEXT NOT NULL DEFAULT ''"},
		{"root_cause", "TEXT NOT NULL DEFAULT ''"},
		{"remediation", "TEXT NOT NULL DEFAULT ''"},
	} {
		ctx, cancel = context.WithTimeout(context.Background(), queryTimeout)
		migrationErr = s.EnsureColumn(ctx, s.serverWriteDB, "compliance_breaches", column.name, column.definition)
		cancel()
		if migrationErr != nil {
			return fmt.Errorf("failed to add compliance_breaches.%s: %w", column.name, migrationErr)
		}
	}
	for _, column := range []struct{ name, definition string }{
		{"visible", "BOOLEAN NOT NULL DEFAULT 1"},
		{"handle", "TEXT NOT NULL DEFAULT ''"},
		{"credit_pref", "TEXT NOT NULL DEFAULT ''"},
	} {
		ctx, cancel = context.WithTimeout(context.Background(), queryTimeout)
		migrationErr = s.EnsureColumn(ctx, s.serverWriteDB, "security_thanks", column.name, column.definition)
		cancel()
		if migrationErr != nil {
			return fmt.Errorf("failed to add security_thanks.%s: %w", column.name, migrationErr)
		}
	}
	ctx, cancel = context.WithTimeout(context.Background(), queryTimeout)
	_, migrationErr = s.serverWriteDB.ExecContext(ctx, `UPDATE security_thanks SET credit_pref=CASE WHEN credit LIKE 'Anonymous Researcher #%' THEN 'anon' WHEN handle<>'' THEN 'handle' ELSE 'name' END WHERE credit_pref=''`)
	cancel()
	if migrationErr != nil {
		return fmt.Errorf("failed to migrate security_thanks credit preferences: %w", migrationErr)
	}

	// Idempotent schema updates — safe to run on every startup.
	serverUpdates := []string{
		`CREATE INDEX IF NOT EXISTS idx_admin_sessions_admin ON admin_sessions(admin_id)`,
		`CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires ON admin_sessions(expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON rate_limits(window_start)`,
		`CREATE INDEX IF NOT EXISTS idx_scheduler_history_task ON scheduler_history(task_id)`,
		`CREATE INDEX IF NOT EXISTS idx_scheduler_history_started ON scheduler_history(started_at)`,
		`CREATE INDEX IF NOT EXISTS idx_backups_created_at ON backups(created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_security_reports_status ON security_reports(status, created_at)`,
	}
	for _, query := range serverUpdates {
		ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
		_, err := s.execSchemaStatement(ctx, s.serverWriteDB, query)
		cancel()
		if err != nil {
			return fmt.Errorf("failed to apply schema update: %w", err)
		}
	}
	schemeCtx, schemeCancel := context.WithTimeout(context.Background(), queryTimeout)
	schemeErr := s.EnsureColumn(schemeCtx, s.serverWriteDB, "learned_origins", "scheme", "TEXT NOT NULL DEFAULT 'https' CHECK (scheme IN ('http','https'))")
	schemeCancel()
	if schemeErr != nil {
		return fmt.Errorf("failed to add learned_origins.scheme: %w", schemeErr)
	}
	auditColumns := []struct{ name, definition string }{
		{"timestamp", "INTEGER NOT NULL DEFAULT 0"}, {"level", "TEXT NOT NULL DEFAULT 'info'"},
		{"category", "TEXT NOT NULL DEFAULT 'server'"}, {"actor_type", "TEXT"}, {"actor_id", "TEXT"},
		{"actor_ip", "TEXT"}, {"target_type", "TEXT"}, {"target_id", "TEXT"}, {"success", "INTEGER NOT NULL DEFAULT 1"},
	}
	for _, column := range auditColumns {
		exists, err := s.schemaColumnExists(context.Background(), s.serverWriteDB, "audit_log", column.name)
		if err != nil {
			return fmt.Errorf("inspect audit_log.%s: %w", column.name, err)
		}
		if !exists {
			ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
			err = s.EnsureColumn(ctx, s.ServerDB, "audit_log", column.name, column.definition)
			cancel()
			if err != nil {
				return fmt.Errorf("add audit_log.%s: %w", column.name, err)
			}
		}
	}
	for _, query := range []string{
		`CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_category ON audit_log(category)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor_type, actor_id)`,
	} {
		ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
		_, err := s.execSchemaStatement(ctx, s.serverWriteDB, query)
		cancel()
		if err != nil {
			return fmt.Errorf("create audit mirror index: %w", err)
		}
	}
	return nil
}

// initUsersSchema initializes users.db tables
func (s *Store) initUsersSchema() error {
	queries := []string{
		// Admin accounts
		`CREATE TABLE IF NOT EXISTS admins (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL UNIQUE,
			email TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			password_changed_at DATETIME,
			password_temporary BOOLEAN NOT NULL DEFAULT 0,
			is_primary BOOLEAN DEFAULT 0,
			disabled BOOLEAN NOT NULL DEFAULT 0,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			last_login DATETIME
		)`,
		`CREATE TABLE IF NOT EXISTS replication_applied (
			id INTEGER PRIMARY KEY, seq BIGINT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS admin_security_pubkeys (
			admin_id INTEGER PRIMARY KEY,
			public_key TEXT NOT NULL,
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY(admin_id) REFERENCES admins(id) ON DELETE CASCADE
		)`,

		`CREATE TABLE IF NOT EXISTS server_roles (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL UNIQUE,
			permissions_json TEXT NOT NULL DEFAULT '[]',
			builtin BOOLEAN NOT NULL DEFAULT 0,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,

		// Regular users (if multi-user mode enabled)
		`CREATE TABLE IF NOT EXISTS users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL UNIQUE,
			email TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			role_id TEXT REFERENCES server_roles(id),
			password_changed_at DATETIME,
			password_temporary BOOLEAN NOT NULL DEFAULT 0,
			email_verified BOOLEAN DEFAULT 0,
			email_pending TEXT,
			notification_email TEXT,
			notification_email_verified BOOLEAN NOT NULL DEFAULT 0,
			notification_email_pending TEXT,
			use_account_email BOOLEAN NOT NULL DEFAULT 0,
			suspended BOOLEAN DEFAULT 0,
			suspend_reason TEXT,
			deleted_at DATETIME,
			purge_after DATETIME,
			visibility TEXT NOT NULL DEFAULT 'public',
			timezone TEXT NOT NULL DEFAULT '',
			location TEXT NOT NULL DEFAULT '',
			website TEXT NOT NULL DEFAULT '',
			avatar_type TEXT NOT NULL DEFAULT 'gravatar',
			avatar_url TEXT,
			org_visibility INTEGER NOT NULL DEFAULT 1,
			show_email INTEGER NOT NULL DEFAULT 0,
			show_activity INTEGER NOT NULL DEFAULT 1,
			show_orgs INTEGER NOT NULL DEFAULT 1,
			searchable INTEGER NOT NULL DEFAULT 1,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			last_login DATETIME
		)`,
		`CREATE TABLE IF NOT EXISTS urls (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			short_code TEXT NOT NULL UNIQUE,
			long_url TEXT NOT NULL,
			title TEXT,
			description TEXT,
			user_id INTEGER,
			org_id INTEGER,
			custom_code BOOLEAN DEFAULT 0,
			password_hash TEXT,
			expires_at DATETIME,
			visibility TEXT NOT NULL DEFAULT 'public',
			tags TEXT,
			utm_source TEXT,
			utm_medium TEXT,
			utm_campaign TEXT,
			utm_term TEXT,
			utm_content TEXT,
			geo_mode TEXT NOT NULL DEFAULT 'none',
			geo_countries TEXT,
			mobile_url TEXT,
			desktop_url TEXT,
			tablet_url TEXT,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS clicks (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			url_id INTEGER NOT NULL,
			ip_hash TEXT,
			country TEXT,
			city TEXT,
			user_agent TEXT,
			referrer TEXT,
			browser TEXT,
			os TEXT,
			device TEXT,
			is_bot BOOLEAN DEFAULT 0,
			clicked_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (url_id) REFERENCES urls(id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS click_daily_stats (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			url_id INTEGER NOT NULL,
			date DATE NOT NULL,
			clicks INTEGER DEFAULT 0,
			unique_ips INTEGER DEFAULT 0,
			UNIQUE(url_id,date),
			FOREIGN KEY (url_id) REFERENCES urls(id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS qr_codes (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			url_id INTEGER NOT NULL,
			format TEXT NOT NULL,
			size INTEGER NOT NULL,
			style TEXT,
			data BLOB NOT NULL,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (url_id) REFERENCES urls(id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS schema_migrations (
			id TEXT PRIMARY KEY,
			applied_at DATETIME NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS user_preferences (
			user_id INTEGER PRIMARY KEY,
			preferences TEXT NOT NULL DEFAULT '{}',
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS user_consents (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			category TEXT NOT NULL,
			value BOOLEAN NOT NULL,
			policy_version TEXT NOT NULL,
			source TEXT NOT NULL,
			created_at DATETIME NOT NULL,
			FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_user_consents_owner_created ON user_consents(user_id, created_at, id)`,
		`CREATE TABLE IF NOT EXISTS user_data_requests (
			id TEXT PRIMARY KEY,
			subject_id TEXT NOT NULL,
			user_id INTEGER,
			kind TEXT NOT NULL CHECK(kind IN ('export','deletion')),
			status TEXT NOT NULL CHECK(status IN ('queued','processing','ready','failed','expired','completed','cancelled')),
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			cooling_until TEXT,
			terminal_at TEXT,
			expires_at TEXT,
			file_path TEXT,
			export_size INTEGER NOT NULL DEFAULT 0,
			error_code TEXT NOT NULL DEFAULT '',
			retry_count INTEGER NOT NULL DEFAULT 0,
			retry_after TEXT,
			status_capability_hash TEXT NOT NULL DEFAULT '',
			status_capability_expires_at TEXT,
			status_capability_consumed_at TEXT,
			deletion_source TEXT NOT NULL DEFAULT 'self'
		)`,
		`CREATE TABLE IF NOT EXISTS privacy_subjects (
			subject_ref TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL UNIQUE,
			created_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_user_data_requests_active ON user_data_requests(user_id,kind,status)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_user_data_requests_one_active ON user_data_requests(user_id,kind) WHERE status IN ('queued','processing')`,
		`CREATE TABLE IF NOT EXISTS user_reauthentication_proofs (
			user_id INTEGER NOT NULL,
			credential_fingerprint TEXT NOT NULL,
			proof_hash TEXT NOT NULL UNIQUE,
			expires_at TEXT NOT NULL,
			created_at TEXT NOT NULL,
			PRIMARY KEY(user_id,credential_fingerprint)
		)`,

		// Sessions — ip_address, user_agent, last_activity required by the
		// active-sessions UI (spec PART 23 security/sessions page).
		`CREATE TABLE IF NOT EXISTS sessions (
			id TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL,
			user_type TEXT NOT NULL,
			data TEXT,
			ip_address TEXT,
			user_agent TEXT,
			last_activity DATETIME DEFAULT CURRENT_TIMESTAMP,
			expires_at DATETIME NOT NULL,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,

		// Unified API tokens table per AI.md PART 11.
		// All token types (adm_, usr_, org_) live here; owner_type distinguishes them.
		`CREATE TABLE IF NOT EXISTS tokens (
			id           INTEGER PRIMARY KEY AUTOINCREMENT,
			owner_type   TEXT NOT NULL,
			owner_id     INTEGER NOT NULL,
			name         TEXT NOT NULL DEFAULT 'default',
			token_hash   TEXT NOT NULL UNIQUE,
			token_prefix TEXT NOT NULL DEFAULT '',
			token_last4  TEXT NOT NULL DEFAULT '',
			scope        TEXT NOT NULL DEFAULT 'global',
			expires_at   TIMESTAMP,
			last_used_at TIMESTAMP,
			created_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			saml_source TEXT NOT NULL DEFAULT '',
			saml_name_id TEXT NOT NULL DEFAULT '',
			saml_session_index TEXT NOT NULL DEFAULT '',
			UNIQUE(owner_type, owner_id, name)
		)`,
		`CREATE TABLE IF NOT EXISTS revoked_tokens (
			token_hash TEXT PRIMARY KEY,
			token_prefix TEXT NOT NULL DEFAULT '',
			revoked_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,

		// api_tokens kept for backward compatibility — no longer written by token service.
		`CREATE TABLE IF NOT EXISTS api_tokens (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			user_type TEXT NOT NULL,
			token_hash TEXT NOT NULL UNIQUE,
			token_prefix TEXT,
			name TEXT,
			permissions TEXT,
			last_used DATETIME,
			expires_at DATETIME,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,

		// Server configuration (key-value store)
		`CREATE TABLE IF NOT EXISTS server_config (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			updated_by TEXT
		)`,

		`CREATE TABLE IF NOT EXISTS org_audit_log (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			org_id INTEGER NOT NULL,
			actor_id INTEGER,
			slug_snapshot TEXT NOT NULL DEFAULT '',
			action TEXT NOT NULL,
			target TEXT NOT NULL DEFAULT '',
			details TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,
		// Organizations
		`CREATE TABLE IF NOT EXISTS organizations (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			slug TEXT NOT NULL UNIQUE,
			owner_id INTEGER NOT NULL,
			description TEXT NOT NULL DEFAULT '',
			website TEXT NOT NULL DEFAULT '',
			location TEXT NOT NULL DEFAULT '',
			visibility TEXT NOT NULL DEFAULT 'public',
			avatar_type TEXT NOT NULL DEFAULT 'gravatar',
			avatar_url TEXT,
			org_email TEXT,
			org_email_verified BOOLEAN NOT NULL DEFAULT 0,
			org_email_pending TEXT,
			org_email_token_hash TEXT,
			org_email_token_expires_at TEXT,
			status TEXT NOT NULL DEFAULT 'active',
			disabled_at DATETIME,
			disabled_by INTEGER,
			deleted_at DATETIME,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS org_preferences (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			org_id INTEGER NOT NULL UNIQUE,
			default_member_role TEXT NOT NULL DEFAULT 'member',
			require_2fa BOOLEAN NOT NULL DEFAULT 0,
			allow_invites BOOLEAN NOT NULL DEFAULT 1,
			show_members BOOLEAN NOT NULL DEFAULT 1,
			show_activity BOOLEAN NOT NULL DEFAULT 1,
			notify_new_member BOOLEAN NOT NULL DEFAULT 1,
			notify_member_leave BOOLEAN NOT NULL DEFAULT 1,
			notify_role_change BOOLEAN NOT NULL DEFAULT 1,
			notify_token_activity BOOLEAN NOT NULL DEFAULT 1,
			notify_activity_summary BOOLEAN NOT NULL DEFAULT 0,
			notify_billing BOOLEAN NOT NULL DEFAULT 1,
			use_owner_email BOOLEAN NOT NULL DEFAULT 0,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
		)`,

		// Organization members
		`CREATE TABLE IF NOT EXISTS org_members (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			org_id INTEGER NOT NULL,
			user_id INTEGER NOT NULL,
			role TEXT NOT NULL DEFAULT 'member',
			joined_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(org_id, user_id),
			FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		)`,

		// Custom domains (PART 36)
		`CREATE TABLE IF NOT EXISTS custom_domains (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			owner_type TEXT NOT NULL,
			owner_id INTEGER NOT NULL,
			domain TEXT NOT NULL UNIQUE,
			is_apex BOOLEAN DEFAULT 0,
			is_wildcard BOOLEAN DEFAULT 0,
			verification_status TEXT NOT NULL DEFAULT 'pending',
			verification_token TEXT NOT NULL DEFAULT '',
			verified_at DATETIME,
			verified_ip TEXT,
			last_check_at DATETIME,
			check_count INTEGER DEFAULT 0,
			ssl_enabled BOOLEAN DEFAULT 0,
			ssl_status TEXT NOT NULL DEFAULT 'none',
			ssl_challenge TEXT,
			ssl_provider TEXT,
			ssl_credentials TEXT,
			ssl_cert_pem TEXT,
			ssl_key_pem TEXT,
			ssl_issued_at DATETIME,
			ssl_expires_at DATETIME,
			ssl_last_error TEXT,
			status TEXT NOT NULL DEFAULT 'pending',
			suspended_reason TEXT,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,

		// Custom domain audit log
		`CREATE TABLE IF NOT EXISTS custom_domain_audit (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			domain_id INTEGER NOT NULL,
			action TEXT NOT NULL,
			actor_type TEXT NOT NULL,
			actor_id INTEGER,
			details TEXT,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (domain_id) REFERENCES custom_domains(id) ON DELETE CASCADE
		)`,

		// Password reset tokens per PART 23
		`CREATE TABLE IF NOT EXISTS password_resets (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			token_hash TEXT NOT NULL UNIQUE,
			user_type TEXT NOT NULL,
			user_id INTEGER NOT NULL,
			created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			expires_at INTEGER NOT NULL,
			used_at INTEGER
		)`,

		// Invites — shared single-use tokens for admin-registration invites
		// (PART 17), user-registration invites (PART 34), and org-membership
		// invites (PART 35). SHA-256 hashed at rest, 7-day default expiry.
		// User and organization invites are always single-use. Only generic
		// Server Admin invites may raise max_uses or set it to 0 (unlimited).
		// Consumption is atomic through use_count.
		`CREATE TABLE IF NOT EXISTS invites (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			token_hash TEXT NOT NULL UNIQUE,
			kind TEXT NOT NULL,
			username TEXT NOT NULL DEFAULT '',
			email TEXT NOT NULL DEFAULT '',
			org_id INTEGER,
			role TEXT NOT NULL DEFAULT '',
			label TEXT NOT NULL DEFAULT '',
			created_by INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			expires_at INTEGER NOT NULL,
			max_uses INTEGER NOT NULL DEFAULT 1,
			use_count INTEGER NOT NULL DEFAULT 0,
			revoked INTEGER NOT NULL DEFAULT 0,
			used_at INTEGER,
			used_by INTEGER,
			FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
		)`,

		// Email verification tokens per PART 23
		`CREATE TABLE IF NOT EXISTS email_verifications (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			token_hash TEXT NOT NULL UNIQUE,
			user_type TEXT NOT NULL,
			user_id INTEGER NOT NULL,
			email TEXT NOT NULL,
			purpose TEXT NOT NULL DEFAULT 'registration',
			created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			expires_at INTEGER NOT NULL,
			verified_at INTEGER
		)`,
		`CREATE TABLE IF NOT EXISTS user_activations (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			token_hash TEXT NOT NULL UNIQUE,
			user_id INTEGER NOT NULL,
			created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			expires_at INTEGER NOT NULL,
			used_at INTEGER
		)`,

		// TOTP secrets per PART 23
		`CREATE TABLE IF NOT EXISTS totp_secrets (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_type TEXT NOT NULL,
			user_id INTEGER NOT NULL,
			secret TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 0,
			backup_codes TEXT,
			created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			last_used INTEGER,
			UNIQUE(user_type, user_id)
		)`,
		`CREATE TABLE IF NOT EXISTS totp_pending_acknowledgements (
			id_hash TEXT PRIMARY KEY,
			user_type TEXT NOT NULL,
			user_id INTEGER NOT NULL,
			setup_created_at INTEGER NOT NULL,
			secret_hash TEXT NOT NULL DEFAULT '',
			recovery_hash TEXT NOT NULL DEFAULT '',
			expires_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_totp_pending_ack_expiry ON totp_pending_acknowledgements(expires_at)`,

		// Passkey credentials (WebAuthn v3 per PART 34)
		`CREATE TABLE IF NOT EXISTS passkey_credentials (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL,
			credential_id TEXT NOT NULL UNIQUE,
			public_key BLOB NOT NULL,
			attestation_type TEXT NOT NULL DEFAULT '',
			aaguid TEXT NOT NULL DEFAULT '',
			sign_count INTEGER NOT NULL DEFAULT 0,
			user_verified INTEGER NOT NULL DEFAULT 0,
			backup_eligible INTEGER NOT NULL DEFAULT 0,
			backup_state INTEGER NOT NULL DEFAULT 0,
			name TEXT NOT NULL DEFAULT '',
			active INTEGER NOT NULL DEFAULT 1,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			last_used DATETIME,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS admin_passkey_credentials (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL,
			credential_id TEXT NOT NULL UNIQUE,
			public_key BLOB NOT NULL,
			attestation_type TEXT NOT NULL DEFAULT '',
			aaguid TEXT NOT NULL DEFAULT '',
			sign_count INTEGER NOT NULL DEFAULT 0,
			user_verified INTEGER NOT NULL DEFAULT 0,
			backup_eligible INTEGER NOT NULL DEFAULT 0,
			backup_state INTEGER NOT NULL DEFAULT 0,
			name TEXT NOT NULL DEFAULT '',
			active INTEGER NOT NULL DEFAULT 1,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			last_used DATETIME
		)`,
		`CREATE TABLE IF NOT EXISTS webauthn_sessions (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL,
			session_data BLOB NOT NULL,
			expires_at INTEGER NOT NULL,
			purpose TEXT NOT NULL DEFAULT 'login',
			binding_hash TEXT,
			origin TEXT,
			rp_id TEXT
		)`,
		`CREATE INDEX IF NOT EXISTS idx_webauthn_sessions_expiry ON webauthn_sessions(expires_at)`,
		`CREATE TABLE IF NOT EXISTS passkey_pending_acknowledgements (
			id_hash TEXT PRIMARY KEY,
			user_id TEXT NOT NULL,
			credential_id TEXT NOT NULL,
			expires_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_passkey_pending_ack_expiry ON passkey_pending_acknowledgements(expires_at)`,

		// Recovery keys for 2FA/passkey recovery (hashed, single-use, per PART 34)
		`CREATE TABLE IF NOT EXISTS recovery_keys (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL,
			key_hash TEXT NOT NULL,
			used INTEGER NOT NULL DEFAULT 0,
			used_at DATETIME,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		)`,

		// User sessions (spec lines 12355-12366) — regular user sessions in users.db
		`CREATE TABLE IF NOT EXISTS user_sessions (
			id          TEXT PRIMARY KEY,
			user_id     INTEGER NOT NULL,
			ip_address  TEXT NOT NULL DEFAULT '',
			user_agent  TEXT,
			created_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			expires_at  INTEGER NOT NULL,
			last_active INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			must_change_password INTEGER NOT NULL DEFAULT 0,
			auth_source TEXT NOT NULL DEFAULT '',
			source TEXT NOT NULL DEFAULT 'local',
			idp_sid TEXT,
			idp_sub TEXT,
			idp_id_token TEXT,
			saml_name_id TEXT NOT NULL DEFAULT '',
			saml_session_index TEXT NOT NULL DEFAULT ''
		)`,

		// Passkeys (spec lines 12374-12387) — WebAuthn credentials keyed by user_type+user_id
		`CREATE TABLE IF NOT EXISTS passkeys (
			id          TEXT PRIMARY KEY,
			user_type   TEXT NOT NULL,
			user_id     INTEGER NOT NULL,
			name        TEXT NOT NULL,
			public_key  TEXT NOT NULL,
			sign_count  INTEGER NOT NULL DEFAULT 0,
			transports  TEXT,
			aaguid      TEXT,
			created_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			last_used   INTEGER
		)`,
		// Persistent WebUI notifications are separated by principal type so a
		// user/admin query can never enumerate the other principal's records.
		`CREATE TABLE IF NOT EXISTS user_notifications (
			id TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL,
			type TEXT NOT NULL,
			title TEXT NOT NULL,
			message TEXT NOT NULL,
			link TEXT NOT NULL DEFAULT '',
			is_read BOOLEAN NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS admin_notifications (
			id TEXT PRIMARY KEY,
			admin_id INTEGER NOT NULL,
			type TEXT NOT NULL,
			title TEXT NOT NULL,
			message TEXT NOT NULL,
			link TEXT NOT NULL DEFAULT '',
			is_read BOOLEAN NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_user_notifications_owner_created ON user_notifications(user_id,created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_user_notifications_owner_unread ON user_notifications(user_id,is_read,created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_admin_notifications_owner_created ON admin_notifications(admin_id,created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_admin_notifications_owner_unread ON admin_notifications(admin_id,is_read,created_at)`,
	}

	for _, query := range queries {
		ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
		_, err := s.execSchemaStatement(ctx, s.usersWriteDB, query)
		cancel()
		if err != nil {
			return fmt.Errorf("failed to create table: %w", err)
		}
	}

	// Idempotent schema updates — safe to run on every startup.
	usersUpdates := []string{
		`CREATE INDEX IF NOT EXISTS idx_urls_short_code ON urls(short_code)`,
		`CREATE INDEX IF NOT EXISTS idx_urls_user_id ON urls(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_urls_org_id ON urls(org_id)`,
		`CREATE INDEX IF NOT EXISTS idx_urls_expires_at ON urls(expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_clicks_url_id ON clicks(url_id)`,
		`CREATE INDEX IF NOT EXISTS idx_clicks_clicked_at ON clicks(clicked_at)`,
		`CREATE INDEX IF NOT EXISTS idx_click_daily_stats_url_id ON click_daily_stats(url_id)`,
		`CREATE INDEX IF NOT EXISTS idx_click_daily_stats_date ON click_daily_stats(date)`,
		// tokens table indexes (AI.md PART 11)
		`CREATE INDEX IF NOT EXISTS idx_tokens_hash ON tokens(token_hash)`,
		`CREATE INDEX IF NOT EXISTS idx_tokens_owner ON tokens(owner_type, owner_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_api_tokens_user_id ON api_tokens(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_api_tokens_token_hash ON api_tokens(token_hash)`,
		`CREATE INDEX IF NOT EXISTS idx_custom_domains_domain ON custom_domains(domain)`,
		`CREATE INDEX IF NOT EXISTS idx_custom_domains_owner ON custom_domains(owner_type, owner_id)`,
		`CREATE INDEX IF NOT EXISTS idx_custom_domains_status ON custom_domains(status)`,
		`CREATE INDEX IF NOT EXISTS idx_custom_domains_ssl_expires ON custom_domains(ssl_expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_org_members_org_id ON org_members(org_id)`,
		`CREATE INDEX IF NOT EXISTS idx_org_members_user_id ON org_members(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_password_resets_token_hash ON password_resets(token_hash)`,
		`CREATE TABLE IF NOT EXISTS password_history (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			account_kind TEXT NOT NULL CHECK (account_kind IN ('admin', 'user')),
			account_id INTEGER NOT NULL,
			hash TEXT NOT NULL,
			created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
		)`,
		`CREATE INDEX IF NOT EXISTS idx_password_history_owner ON password_history(account_kind, account_id, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_email_verifications_token_hash ON email_verifications(token_hash)`,
		`CREATE INDEX IF NOT EXISTS idx_user_activations_user ON user_activations(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_user_activations_expires ON user_activations(expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_invites_token_hash ON invites(token_hash)`,
		`CREATE INDEX IF NOT EXISTS idx_invites_kind ON invites(kind)`,
		`CREATE INDEX IF NOT EXISTS idx_invites_org_id ON invites(org_id)`,
		`CREATE INDEX IF NOT EXISTS idx_passkey_credentials_user_id ON passkey_credentials(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_passkey_credentials_credential_id ON passkey_credentials(credential_id)`,
		`CREATE INDEX IF NOT EXISTS idx_admin_passkey_credentials_user_id ON admin_passkey_credentials(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_recovery_keys_user_id ON recovery_keys(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_recovery_keys_hash ON recovery_keys(key_hash) WHERE used = 0`,
		`CREATE INDEX IF NOT EXISTS idx_user_sessions_user_id ON user_sessions(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_user_sessions_expires ON user_sessions(expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(user_type, user_id)`,
		// Trusted devices — remember-this-device 2FA bypass (AI.md PART 10/34)
		`CREATE TABLE IF NOT EXISTS trusted_devices (
			id          TEXT PRIMARY KEY,
			user_type   TEXT NOT NULL,
			user_id     INTEGER NOT NULL,
			device_hash TEXT NOT NULL,
			name        TEXT,
			created_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			expires_at  INTEGER NOT NULL,
			last_used   INTEGER
		)`,
		`CREATE INDEX IF NOT EXISTS idx_trusted_devices_user ON trusted_devices(user_type, user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_trusted_devices_expires ON trusted_devices(expires_at)`,
		// Partial sessions — mid-2FA-flow (AI.md PART 10)
		`CREATE TABLE IF NOT EXISTS partial_sessions (
			id         TEXT PRIMARY KEY,
			user_type  TEXT NOT NULL,
			user_id    INTEGER NOT NULL,
			auth_method TEXT NOT NULL DEFAULT 'password' CHECK (auth_method IN ('password', 'server_token')),
			source TEXT NOT NULL DEFAULT 'local',
			idp_sid TEXT,
			idp_sub TEXT,
			idp_id_token TEXT,
			created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			expires_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS account_auth_failures (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_type TEXT NOT NULL,
			user_id INTEGER NOT NULL,
			failed_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS account_auth_lockouts (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_type TEXT NOT NULL,
			user_id INTEGER NOT NULL,
			locked_until INTEGER NOT NULL DEFAULT 0,
			permanent INTEGER NOT NULL DEFAULT 0,
			updated_at INTEGER NOT NULL,
			UNIQUE(user_type,user_id)
		)`,
		`CREATE TABLE IF NOT EXISTS security_ip_auth_failures (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ip TEXT NOT NULL,
			failed_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS security_ip_blocks (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ip TEXT NOT NULL,
			cidr TEXT NOT NULL DEFAULT '',
			type TEXT NOT NULL,
			reason TEXT NOT NULL,
			blocked_at INTEGER NOT NULL,
			expires_at INTEGER,
			offense_count INTEGER NOT NULL DEFAULT 1,
			auto_blocked INTEGER NOT NULL DEFAULT 1,
				blocked_by TEXT NOT NULL DEFAULT '',
				released_at INTEGER
		)`,
		`CREATE INDEX IF NOT EXISTS idx_account_auth_failures_identity_time ON account_auth_failures(user_type,user_id,failed_at)`,
		`CREATE INDEX IF NOT EXISTS idx_account_auth_lockouts_expiry ON account_auth_lockouts(permanent,locked_until)`,
		`CREATE INDEX IF NOT EXISTS idx_security_ip_failures_ip_time ON security_ip_auth_failures(ip,failed_at)`,
		`CREATE INDEX IF NOT EXISTS idx_security_ip_blocks_ip_expiry ON security_ip_blocks(ip,expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_account_auth_failures_account_time ON account_auth_failures(user_type,user_id,failed_at)`,
		`CREATE INDEX IF NOT EXISTS idx_partial_sessions_expires ON partial_sessions(expires_at)`,
		// Scheduler task tracking and backup history live in server.db —
		// see initServerSchema (scheduler_tasks/scheduler_history/backups
		// tables). This file previously duplicated all three here, which
		// was a bug (same pattern as the audit_log duplication fixed
		// separately) — server.db's copies are the single source of truth.
		// DB-backed rate limits — supplement in-memory limiter (AI.md PART 10)
		`CREATE TABLE IF NOT EXISTS rate_limits (
			key          TEXT PRIMARY KEY,
			count        INTEGER NOT NULL DEFAULT 1,
			window_start INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			updated_at   INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
		)`,
		`CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON rate_limits(window_start)`,
	}
	for _, query := range usersUpdates {
		ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
		_, err := s.execSchemaStatement(ctx, s.usersWriteDB, query)
		cancel()
		if err != nil {
			return fmt.Errorf("failed to apply schema update: %w", err)
		}
	}

	// Column additions — SQLite has no IF NOT EXISTS for ADD COLUMN.
	// These are silently ignored when the column already exists (duplicate column error).
	addColumnQueries := []string{
		`ALTER TABLE admins ADD COLUMN password_changed_at DATETIME`,
		`ALTER TABLE admins ADD COLUMN password_temporary BOOLEAN NOT NULL DEFAULT 0`,
		`ALTER TABLE admins ADD COLUMN disabled BOOLEAN NOT NULL DEFAULT 0`,
		`ALTER TABLE users ADD COLUMN password_changed_at DATETIME`,
		`ALTER TABLE users ADD COLUMN password_temporary BOOLEAN NOT NULL DEFAULT 0`,
		`ALTER TABLE users ADD COLUMN deleted_at DATETIME`,
		`ALTER TABLE users ADD COLUMN purge_after DATETIME`,
		`ALTER TABLE user_sessions ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE user_sessions ADD COLUMN auth_source TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE user_sessions ADD COLUMN source TEXT NOT NULL DEFAULT 'local'`,
		`ALTER TABLE user_sessions ADD COLUMN idp_sid TEXT`,
		`ALTER TABLE user_sessions ADD COLUMN idp_sub TEXT`,
		`ALTER TABLE user_sessions ADD COLUMN idp_id_token TEXT`,
		`ALTER TABLE user_sessions ADD COLUMN saml_name_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE user_sessions ADD COLUMN saml_session_index TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE partial_sessions ADD COLUMN source TEXT NOT NULL DEFAULT 'local'`,
		`ALTER TABLE partial_sessions ADD COLUMN idp_sid TEXT`,
		`ALTER TABLE partial_sessions ADD COLUMN idp_sub TEXT`,
		`ALTER TABLE partial_sessions ADD COLUMN idp_id_token TEXT`,
		`ALTER TABLE users ADD COLUMN role_id TEXT REFERENCES server_roles(id)`,
		`ALTER TABLE api_tokens ADD COLUMN token_prefix TEXT`,
		`ALTER TABLE tokens ADD COLUMN saml_source TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE tokens ADD COLUMN saml_name_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE tokens ADD COLUMN saml_session_index TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE invites ADD COLUMN label TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE totp_secrets ADD COLUMN key_version INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE totp_pending_acknowledgements ADD COLUMN secret_hash TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE totp_pending_acknowledgements ADD COLUMN recovery_hash TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE passkey_credentials ADD COLUMN active INTEGER NOT NULL DEFAULT 1`,
		`ALTER TABLE admin_passkey_credentials ADD COLUMN active INTEGER NOT NULL DEFAULT 1`,
		`ALTER TABLE webauthn_sessions ADD COLUMN purpose TEXT NOT NULL DEFAULT 'login'`,
		`ALTER TABLE webauthn_sessions ADD COLUMN binding_hash TEXT`,
		`ALTER TABLE webauthn_sessions ADD COLUMN origin TEXT`,
		`ALTER TABLE webauthn_sessions ADD COLUMN rp_id TEXT`,
		`ALTER TABLE users ADD COLUMN display_name TEXT`,
		`ALTER TABLE users ADD COLUMN avatar_type TEXT NOT NULL DEFAULT 'gravatar'`,
		`ALTER TABLE users ADD COLUMN avatar_url TEXT`,
		`ALTER TABLE users ADD COLUMN bio TEXT`,
		`ALTER TABLE users ADD COLUMN timezone TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN location TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN website TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN visibility TEXT NOT NULL DEFAULT 'public'`,
		`ALTER TABLE users ADD COLUMN show_email INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE users ADD COLUMN show_activity INTEGER NOT NULL DEFAULT 1`,
		`ALTER TABLE users ADD COLUMN show_orgs INTEGER NOT NULL DEFAULT 1`,
		`ALTER TABLE users ADD COLUMN searchable INTEGER NOT NULL DEFAULT 1`,
		`ALTER TABLE users ADD COLUMN email_pending TEXT`,
		`ALTER TABLE users ADD COLUMN notification_email TEXT`,
		`ALTER TABLE users ADD COLUMN notification_email_verified BOOLEAN NOT NULL DEFAULT 0`,
		`ALTER TABLE users ADD COLUMN notification_email_pending TEXT`,
		`ALTER TABLE users ADD COLUMN use_account_email BOOLEAN NOT NULL DEFAULT 0`,
		`ALTER TABLE email_verifications ADD COLUMN purpose TEXT NOT NULL DEFAULT 'registration'`,
		`ALTER TABLE custom_domains ADD COLUMN verification_token TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE organizations ADD COLUMN description TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE organizations ADD COLUMN website TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE organizations ADD COLUMN location TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE organizations ADD COLUMN visibility TEXT NOT NULL DEFAULT 'public'`,
		`ALTER TABLE organizations ADD COLUMN avatar_type TEXT NOT NULL DEFAULT 'gravatar'`,
		`ALTER TABLE organizations ADD COLUMN avatar_url TEXT`,
		`ALTER TABLE organizations ADD COLUMN org_email TEXT`,
		`ALTER TABLE organizations ADD COLUMN org_email_verified BOOLEAN NOT NULL DEFAULT 0`,
		`ALTER TABLE organizations ADD COLUMN org_email_pending TEXT`,
		`ALTER TABLE organizations ADD COLUMN org_email_token_hash TEXT`,
		`ALTER TABLE organizations ADD COLUMN org_email_token_expires_at TEXT`,
		`ALTER TABLE organizations ADD COLUMN status TEXT NOT NULL DEFAULT 'active'`,
		`ALTER TABLE organizations ADD COLUMN disabled_at DATETIME`,
		`ALTER TABLE organizations ADD COLUMN disabled_by INTEGER`,
		`ALTER TABLE organizations ADD COLUMN deleted_at DATETIME`,
		`ALTER TABLE org_audit_log ADD COLUMN slug_snapshot TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE org_preferences ADD COLUMN notify_role_change BOOLEAN NOT NULL DEFAULT 1`,
		`ALTER TABLE org_preferences ADD COLUMN notify_token_activity BOOLEAN NOT NULL DEFAULT 1`,
		`ALTER TABLE org_preferences ADD COLUMN notify_activity_summary BOOLEAN NOT NULL DEFAULT 0`,
		`ALTER TABLE org_preferences ADD COLUMN notify_billing BOOLEAN NOT NULL DEFAULT 1`,
		`ALTER TABLE org_preferences ADD COLUMN use_owner_email BOOLEAN NOT NULL DEFAULT 0`,
		// External identity provenance per AI.md PART 34: auth_source is
		// 'local' | 'oidc:{provider}' | 'ldap:{provider}' | 'saml:{provider}'.
		`ALTER TABLE admins ADD COLUMN external_id TEXT`,
		`ALTER TABLE admins ADD COLUMN auth_source TEXT NOT NULL DEFAULT 'local'`,
		`ALTER TABLE admins ADD COLUMN external_synced_at DATETIME`,
		`ALTER TABLE admins ADD COLUMN groups TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE users ADD COLUMN external_id TEXT`,
		`ALTER TABLE users ADD COLUMN auth_source TEXT NOT NULL DEFAULT 'local'`,
		`ALTER TABLE users ADD COLUMN external_synced_at DATETIME`,
		`ALTER TABLE users ADD COLUMN groups TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'`,
		`ALTER TABLE users ADD COLUMN org_visibility INTEGER NOT NULL DEFAULT 1`,
		`ALTER TABLE user_data_requests ADD COLUMN status_capability_hash TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE user_data_requests ADD COLUMN retry_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE user_data_requests ADD COLUMN retry_after TEXT`,
		`ALTER TABLE user_data_requests ADD COLUMN status_capability_expires_at TEXT`,
		`ALTER TABLE user_data_requests ADD COLUMN status_capability_consumed_at TEXT`,
		`ALTER TABLE user_data_requests ADD COLUMN deletion_source TEXT NOT NULL DEFAULT 'self'`,
	}
	for _, q := range addColumnQueries {
		ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
		_, err := s.execSchemaStatement(ctx, s.usersWriteDB, q)
		cancel()
		if err != nil {
			return fmt.Errorf("failed to apply user schema migration: %w", err)
		}
	}
	if _, err := s.usersWriteDB.ExecContext(context.Background(), `UPDATE user_sessions SET source=auth_source WHERE auth_source<>'' AND source='local'`); err != nil {
		return fmt.Errorf("failed to migrate user session source: %w", err)
	}
	if _, err := s.execSchemaStatement(context.Background(), s.usersWriteDB, `CREATE INDEX IF NOT EXISTS idx_user_sessions_idp ON user_sessions(source,idp_sid,idp_sub)`); err != nil {
		return fmt.Errorf("failed to create user session identity index: %w", err)
	}
	if err := s.EnsureColumn(context.Background(), s.UsersDB, "security_ip_blocks", "released_at", "INTEGER"); err != nil {
		return fmt.Errorf("failed to add security IP block release history: %w", err)
	}
	if err := s.EnsureColumn(context.Background(), s.UsersDB, "tokens", "token_last4", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return fmt.Errorf("failed to add token display suffix: %w", err)
	}
	if err := s.EnsureColumn(context.Background(), s.UsersDB, "partial_sessions", "auth_method", "TEXT NOT NULL DEFAULT 'password'"); err != nil {
		return fmt.Errorf("failed to add partial session authentication method: %w", err)
	}
	if _, err := s.execSchemaStatement(context.Background(), s.usersWriteDB, `CREATE INDEX IF NOT EXISTS idx_security_ip_blocks_released_expiry ON security_ip_blocks(released_at,expires_at)`); err != nil {
		return fmt.Errorf("failed to index security IP block history: %w", err)
	}

	for _, query := range []string{
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_admin_external_identity ON admins(auth_source, external_id)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_user_external_identity ON users(auth_source, external_id)`,
		`CREATE INDEX IF NOT EXISTS idx_users_org_visibility ON users(visibility, org_visibility)`,
		`CREATE INDEX IF NOT EXISTS idx_users_role_id ON users(role_id)`,
	} {
		ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
		_, err := s.execSchemaStatement(ctx, s.usersWriteDB, query)
		cancel()
		if err != nil {
			return fmt.Errorf("failed to create external identity index: %w", err)
		}
	}
	for _, source := range []struct{ table, userType string }{{"admins", "admin"}, {"users", "user"}} {
		if err := s.migrateLegacyTOTPColumns(source.table, source.userType); err != nil {
			slog.Error("TOTP schema migration failed; legacy values will be retried at next start", "source_table", source.table, "error", err)
		}
	}

	return nil
}

func (s *Store) migrateLegacyTOTPColumns(table, userType string) error {
	secretColumn, err := s.schemaColumnExists(context.Background(), s.usersWriteDB, table, "totp_secret")
	if err != nil {
		return fmt.Errorf("inspect %s.totp_secret: %w", table, err)
	}
	enabledColumn, err := s.schemaColumnExists(context.Background(), s.usersWriteDB, table, "totp_enabled")
	if err != nil {
		return fmt.Errorf("inspect %s.totp_enabled: %w", table, err)
	}
	if !secretColumn && !enabledColumn {
		return nil
	}
	setNull := make([]string, 0, 2)
	if secretColumn {
		setNull = append(setNull, "totp_secret=NULL")
	}
	if enabledColumn {
		setNull = append(setNull, "totp_enabled=NULL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()
	tx, err := s.usersWriteDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin %s TOTP migration: %w", table, err)
	}
	defer func() { _ = tx.Rollback() }()
	secretExpr, enabledExpr := "NULL", "0"
	if secretColumn {
		secretExpr = "totp_secret"
	}
	if enabledColumn {
		enabledExpr = "totp_enabled"
	}
	var predicates []string
	if secretColumn {
		predicates = append(predicates, "totp_secret IS NOT NULL")
	}
	if enabledColumn {
		enabledPredicate := "totp_enabled = 1"
		if s.driver == "postgres" || s.driver == "postgresql" {
			enabledPredicate = "totp_enabled IS TRUE"
		}
		predicates = append(predicates, enabledPredicate)
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, `+secretExpr+`, `+enabledExpr+` FROM `+table+` WHERE `+strings.Join(predicates, " OR "))
	if err != nil {
		return fmt.Errorf("read legacy %s TOTP records: %w", table, err)
	}
	type legacyTOTP struct {
		id      int64
		secret  sql.NullString
		enabled sql.NullBool
	}
	var legacy []legacyTOTP
	for rows.Next() {
		var row legacyTOTP
		if err := rows.Scan(&row.id, &row.secret, &row.enabled); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan legacy %s TOTP record: %w", table, err)
		}
		if row.secret.Valid || (row.enabled.Valid && row.enabled.Bool) {
			legacy = append(legacy, row)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate legacy %s TOTP records: %w", table, err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close legacy %s TOTP records: %w", table, err)
	}
	for _, row := range legacy {
		var existing int
		err := tx.QueryRowContext(ctx, `SELECT 1 FROM totp_secrets WHERE user_type=? AND user_id=?`, userType, row.id).Scan(&existing)
		if err == nil {
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("check canonical %s TOTP record %d: %w", table, row.id, err)
		}
		secret := ""
		if row.secret.Valid {
			secret = row.secret.String
		}
		enabled := 0
		if row.enabled.Valid && row.enabled.Bool {
			enabled = 1
		}
		keyVersion := 0
		if strings.HasPrefix(secret, "enc:v1:") {
			keyVersion = 1
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO totp_secrets (user_type,user_id,secret,enabled,backup_codes,created_at,key_version) VALUES (?,?,?,?,?,?,?)`, userType, row.id, secret, enabled, "[]", time.Now().UTC().Unix(), keyVersion); err != nil {
			return fmt.Errorf("copy legacy %s TOTP record %d: %w", table, row.id, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE `+table+` SET `+strings.Join(setNull, ",")); err != nil {
		return fmt.Errorf("clear legacy %s TOTP columns: %w", table, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit %s TOTP migration: %w", table, err)
	}
	return nil
}
