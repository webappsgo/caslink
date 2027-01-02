package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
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
	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/logger"
	appmetrics "github.com/webappsgo/caslink/src/metrics"
	sqlitedriver "modernc.org/sqlite"
)

// queryTimeout bounds each schema statement and its transaction.
const queryTimeout = 5 * time.Minute

func schemaOperationContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, queryTimeout)
}

// Store represents the dual database system
type Store struct {
	// ServerDB exposes the server database through role-aware accessors.
	ServerDB DatabaseAccess
	// UsersDB exposes the users database through role-aware accessors.
	UsersDB               DatabaseAccess
	serverWriteDB         *sql.DB
	usersWriteDB          *sql.DB
	driver                string // normalised driver name: sqlite, postgres, mysql, sqlserver
	clusterDatabase       bool
	Cache                 redis.UniversalClient
	cacheFallback         *int32
	auditLogger           *logger.Logger
	cacheType             string
	metrics               []*dbMetricsObserver
	serverReadDB          *sql.DB
	usersReadDB           *sql.DB
	serverLockDB          *sql.DB
	serverDatabasePath    string
	usersDatabasePath     string
	schemaPhase           int
	mfaKeyMu              sync.RWMutex
	mfaEncryptionKey      []byte
	rotationHealth        *rotationHealthState
	replication           *ReplicationService
	mirror                *sqliteMirror
	mirrorMaxAge          time.Duration
	mirrorActive          atomic.Bool
	degraded              atomic.Bool
	degradedAuditRecorded atomic.Bool
	degradedSince         atomic.Int64
	degradedCallbackOnce  atomic.Bool
	degradedCallbackMu    sync.RWMutex
	degradedCallback      func(context.Context, error)
	mirrorOutageNanos     atomic.Int64
	mirrorReplayCount     atomic.Int64
	mirrorConflictCount   atomic.Int64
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
	if s == nil {
		return nil
	}
	if s.Degraded() {
		return errors.New("secret rotation is unavailable while the remote database is degraded")
	}
	if !s.ClusterEnabled() {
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
	if s.Degraded() {
		s.recordMirrorDegradedAudit()
	}
}

// SetDatabaseDegradedHandler installs the one-shot alert callback for a
// transition to local mirror operation.
func (s *Store) SetDatabaseDegradedHandler(handler func(context.Context, error)) {
	if s == nil {
		return
	}
	s.degradedCallbackMu.Lock()
	s.degradedCallback = handler
	s.degradedCallbackMu.Unlock()
	if s.Degraded() {
		s.dispatchDatabaseDegraded(errors.New(databaseDegradedErrorMessage))
	}
}

func (s *Store) dispatchDatabaseDegraded(err error) {
	if s == nil || !s.degradedCallbackOnce.CompareAndSwap(false, true) {
		return
	}
	s.degradedCallbackMu.RLock()
	handler := s.degradedCallback
	s.degradedCallbackMu.RUnlock()
	if handler == nil {
		s.degradedCallbackOnce.Store(false)
		return
	}
	go handler(context.Background(), err)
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
	err := d.store.WriteWithTimeout(ctx, d.role, 10*time.Second, func(tx *sql.Tx) error { var err error; result, err = tx.ExecContext(ctx, q, args...); return err })
	return result, err
}
func (d *DBAccess) Exec(q string, args ...any) (sql.Result, error) {
	return d.ExecContext(context.Background(), q, args...)
}

func (d *DBAccess) ExecContextWithTimeout(ctx context.Context, timeout time.Duration, q string, args ...any) (sql.Result, error) {
	var result sql.Result
	err := d.store.WriteWithTimeout(ctx, d.role, timeout, func(tx *sql.Tx) error {
		var err error
		result, err = tx.ExecContext(ctx, q, args...)
		return err
	})
	return result, err
}

func (d *DBAccess) ExecSchemaContext(ctx context.Context, q string, args ...any) (sql.Result, error) {
	var result sql.Result
	err := d.store.WriteSchema(ctx, d.role, func(tx *sql.Tx) error {
		var err error
		result, err = tx.ExecContext(ctx, q, args...)
		return err
	})
	return result, err
}
func (d *DBAccess) QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	if db := d.store.readMirrorIfFresh(ctx, d.role, q); db != nil {
		return db.QueryContext(ctx, q, args...)
	}
	rows, err := d.store.reader(d.role).QueryContext(ctx, q, args...)
	if err != nil && isRemoteConnectionError(err) && d.store.mirrorActive.Load() {
		d.store.enterDegraded(err)
		if db := d.store.readMirrorIfFresh(ctx, d.role, q); db != nil {
			return db.QueryContext(ctx, q, args...)
		}
	}
	return rows, err
}
func (d *DBAccess) Query(q string, args ...any) (*sql.Rows, error) {
	return d.QueryContext(context.Background(), q, args...)
}
func (d *DBAccess) QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row {
	return d.store.queryRowContext(ctx, d.role, q, args...)
}
func (d *DBAccess) QueryRow(q string, args ...any) *sql.Row {
	return d.QueryRowContext(context.Background(), q, args...)
}
func (d *DBAccess) Ping() error { return d.PingContext(context.Background()) }
func (d *DBAccess) PingContext(ctx context.Context) error {
	err := d.store.writer(d.role).PingContext(ctx)
	if err != nil && isRemoteConnectionError(err) && d.store.mirrorActive.Load() {
		d.store.enterDegraded(err)
	}
	return err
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
	return fn(mirrorReadQuerier{store: s, role: role})
}

func (s *Store) ReadServer(ctx context.Context, fn func(ReadQuerier) error) error {
	return s.Read(ctx, ServerRole, fn)
}

func (s *Store) ReadUsers(ctx context.Context, fn func(ReadQuerier) error) error {
	return s.Read(ctx, UsersRole, fn)
}

// Write runs fn in one immediate write transaction and retries SQLite busy errors.
func (s *Store) Write(ctx context.Context, role DBRole, fn func(*sql.Tx) error) error {
	return s.WriteWithOptions(ctx, role, s.defaultWriteTimeout(), nil, fn)
}

func (s *Store) defaultWriteTimeout() time.Duration {
	timeout := 10 * time.Second
	if s != nil && !s.Degraded() {
		switch s.driver {
		case "postgres", "postgresql", "mysql", "mariadb", "sqlserver", "libsql", "turso":
			timeout = 30 * time.Second
		}
	}
	return timeout
}

func (s *Store) WriteWithTimeout(ctx context.Context, role DBRole, timeout time.Duration, fn func(*sql.Tx) error) error {
	return s.WriteWithOptions(ctx, role, timeout, nil, fn)
}

func (s *Store) WriteSchema(ctx context.Context, role DBRole, fn func(*sql.Tx) error) error {
	return s.WriteWithTimeout(ctx, role, s.schemaWriteTimeout(), fn)
}

func (s *Store) schemaWriteTimeout() time.Duration {
	return queryTimeout
}

func (s *Store) WriteWithOptions(ctx context.Context, role DBRole, timeout time.Duration, opts *sql.TxOptions, fn func(*sql.Tx) error) error {
	db := s.writer(role)
	if db == nil {
		return fmt.Errorf("database role %q is unavailable", role)
	}
	observer := s.metricsFor(role)
	writeSnapshot := observer.writeSnapshot()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if s.Degraded() {
		if s.mirror == nil {
			return errors.New("remote database is degraded and no SQLite mirror is available")
		}
		return s.mirror.writeDegraded(ctx, role, opts, observer, writeSnapshot, fn)
	}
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
	if err != nil && s.mirrorActive.Load() && isRemoteConnectionError(err) {
		s.enterDegraded(err)
		return s.mirror.writeDegraded(ctx, role, opts, observer, writeSnapshot, fn)
	}
	if err == nil && s.mirror != nil && observer != nil {
		for _, table := range observer.writtenSince(writeSnapshot) {
			s.refreshMirrorAfterWrite(ctx, role, "UPDATE "+table)
		}
	}
	return err
}

// WriteWithRowEvents commits the primary write and its complete row-change
// batch atomically when Mixed Mode replicas are enabled.
func (s *Store) WriteWithRowEvents(ctx context.Context, role DBRole, fn func(*sql.Tx) ([]RowEvent, error)) error {
	if fn == nil {
		return errors.New("replicated write callback is required")
	}
	return s.Write(ctx, role, func(tx *sql.Tx) error {
		changes, err := fn(tx)
		if err != nil {
			return err
		}
		if s.replication == nil || len(s.replication.targets) == 0 || len(changes) == 0 {
			return nil
		}
		if _, err := s.AppendRowEventBatch(ctx, tx, s.replication.schemaVersion, changes); err != nil {
			return fmt.Errorf("append primary row events: %w", err)
		}
		return nil
	})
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
var createIndexColumnListPattern = regexp.MustCompile(`(?is)^(\s*CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?[a-z_][a-z0-9_]*\s+ON\s+[a-z_][a-z0-9_]*\s*\()([^)]*)(\).*)$`)
var indexColumnNamePattern = regexp.MustCompile(`(?i)^\s*([a-z_][a-z0-9_]*)(.*)$`)
var addColumnStatementPattern = regexp.MustCompile(`(?i)^\s*ALTER\s+TABLE\s+([a-z_][a-z0-9_]*)\s+ADD\s+COLUMN\s+([a-z_][a-z0-9_]*)\b`)
var schemaIdentifierPattern = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

func (s *Store) execSchemaStatement(ctx context.Context, db *sql.DB, query string) (sql.Result, error) {
	if s.schemaPhase != 0 && schemaStatementPhase(query) != s.schemaPhase {
		return nil, nil
	}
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
			name := qualifyRoleObject(match[1], driver.prefix)
			table := qualifyRoleObject(match[2], driver.prefix)
			var count int
			if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ?`, table, name).Scan(&count); err != nil {
				return nil, err
			}
			if count > 0 {
				return nil, nil
			}
			adaptedQuery, adaptErr := s.adaptMySQLTextIndexPrefixes(ctx, db, query, table)
			if adaptErr != nil {
				return nil, fmt.Errorf("inspect MySQL index column types: %w", adaptErr)
			}
			query = adaptedQuery
		}
	}
	role := UsersRole
	if db == s.writer(ServerRole) {
		role = ServerRole
	}
	var result sql.Result
	err := s.WriteSchema(ctx, role, func(tx *sql.Tx) error {
		var err error
		result, err = tx.ExecContext(ctx, query)
		return err
	})
	return result, err
}

func (s *Store) adaptMySQLTextIndexPrefixes(ctx context.Context, db *sql.DB, query, table string) (string, error) {
	driver, ok := db.Driver().(rebindingDriver)
	if !ok {
		return "", fmt.Errorf("MySQL schema driver does not support role prefixes")
	}
	match := createIndexColumnListPattern.FindStringSubmatch(query)
	if len(match) != 4 {
		return query, nil
	}
	columns := splitSQLCSV(match[2])
	for idx, expression := range columns {
		column := indexColumnNamePattern.FindStringSubmatch(expression)
		if len(column) != 3 || strings.Contains(column[2], "(") {
			continue
		}
		var dataType string
		err := db.QueryRowContext(ctx, `SELECT data_type FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?`, qualifyRoleObject(table, driver.prefix), column[1]).Scan(&dataType)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return "", err
		}
		switch strings.ToLower(dataType) {
		case "tinytext", "text", "mediumtext", "longtext", "tinyblob", "blob", "mediumblob", "longblob":
			columns[idx] = column[1] + "(191)" + column[2]
		}
	}
	return match[1] + strings.Join(columns, ",") + match[3], nil
}

func schemaStatementPhase(query string) int {
	statement := strings.ToUpper(strings.TrimSpace(query))
	switch {
	case strings.HasPrefix(statement, "CREATE TABLE"):
		return 1
	case addColumnStatementPattern.MatchString(query):
		return 2
	case strings.HasPrefix(statement, "CREATE INDEX"), strings.HasPrefix(statement, "CREATE UNIQUE INDEX"),
		strings.HasPrefix(statement, "CREATE VIEW"), strings.HasPrefix(statement, "CREATE TRIGGER"):
		return 4
	default:
		return 3
	}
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
	if s.schemaPhase != 0 && s.schemaPhase != 2 {
		return nil
	}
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

// UsersTableHasColumn reports whether a column exists in the users database role.
func (s *Store) UsersTableHasColumn(ctx context.Context, table, column string) (bool, error) {
	if !schemaIdentifierPattern.MatchString(table) || !schemaIdentifierPattern.MatchString(column) {
		return false, fmt.Errorf("schema table and column names must be simple identifiers")
	}
	return s.schemaColumnExists(ctx, s.usersWriteDB, table, column)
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
	table = schemaTableName(prefix, table)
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

func schemaTableName(prefix, table string) string {
	if prefix == "" || strings.HasPrefix(table, prefix) {
		return table
	}
	return prefix + table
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
	cluster := &Store{
		serverWriteDB:  base.serverWriteDB,
		usersWriteDB:   base.usersWriteDB,
		driver:         strings.ToLower(strings.TrimSpace(driver)),
		Cache:          cache,
		cacheFallback:  base.cacheFallback,
		auditLogger:    base.auditLogger,
		cacheType:      strings.ToLower(strings.TrimSpace(cacheType)),
		metrics:        base.metrics,
		serverReadDB:   base.serverReadDB,
		usersReadDB:    base.usersReadDB,
		serverLockDB:   base.serverLockDB,
		rotationHealth: base.rotationHealthState(),
		replication:    base.replication,
	}
	base.mfaKeyMu.RLock()
	cluster.mfaEncryptionKey = append([]byte(nil), base.mfaEncryptionKey...)
	base.mfaKeyMu.RUnlock()
	cluster.ServerDB = &DBAccess{store: cluster, role: ServerRole}
	cluster.UsersDB = &DBAccess{store: cluster, role: UsersRole}
	return cluster
}

// Close closes both databases
func (s *Store) Close() error {
	var err1, err2 error
	if s.mirror != nil {
		err1 = errors.Join(err1, s.mirror.Close())
		s.mirror = nil
	}
	if s.replication != nil {
		if err := s.replication.Close(); err != nil {
			err1 = err
		}
	}

	if s.serverReadDB != nil && s.serverWriteDB != nil {
		checkpointCtx, checkpointCancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := s.serverWriteDB.ExecContext(checkpointCtx, `PRAGMA wal_checkpoint(TRUNCATE)`)
		checkpointCancel()
		if err != nil {
			err1 = err
		}
	}
	if s.usersReadDB != nil && s.usersWriteDB != nil {
		checkpointCtx, checkpointCancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := s.usersWriteDB.ExecContext(checkpointCtx, `PRAGMA wal_checkpoint(TRUNCATE)`)
		checkpointCancel()
		if err != nil && err2 == nil {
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

// SecurityAllowlistTable returns the physical server-list table for this database mode.
func (s *Store) SecurityAllowlistTable() string {
	if s != nil && s.usesRemoteClusterDatabase() {
		return "srv_security_allowlist"
	}
	return "security_allowlist"
}

func securityAllowlistSchema(table string) string {
	return `CREATE TABLE IF NOT EXISTS ` + table + ` (
		cidr VARCHAR(64) PRIMARY KEY,
		description TEXT NOT NULL,
		added_at VARCHAR(40) NOT NULL,
		added_by VARCHAR(255) NOT NULL
	)`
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
	defer func() { s.schemaPhase = 0 }()
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	existingState, err := inspectResetSQLDatabase(ctx, s.serverWriteDB, s.driver, s.driver != "sqlite" && s.driver != "sqlite2" && s.driver != "sqlite3")
	cancel()
	if err != nil {
		return fmt.Errorf("inspect database before schema initialization: %w", err)
	}
	for phase := 1; phase <= 4; phase++ {
		s.schemaPhase = phase
		if err := s.initServerSchema(); err != nil {
			return fmt.Errorf("server.db schema phase %d failed: %w", phase, err)
		}
		if err := s.initUsersSchema(); err != nil {
			return fmt.Errorf("users.db schema phase %d failed: %w", phase, err)
		}
	}
	if !existingState.HasApplicationTables {
		if err := s.RecordSpecVersion(config.RecordedSpecVersion()); err != nil {
			return fmt.Errorf("record server spec version: %w", err)
		}
	}
	if err := s.runMigrations(); err != nil {
		return fmt.Errorf("run schema steps: %w", err)
	}
	return nil
}

func (s *Store) RecordSpecVersion(version string) error {
	if len(version) != 12 {
		return errors.New("spec version must contain 12 digits")
	}
	for _, digit := range version {
		if digit < '0' || digit > '9' {
			return errors.New("spec version must contain 12 digits")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()
	return s.WriteServer(ctx, func(tx *sql.Tx) error {
		var existing string
		err := tx.QueryRowContext(ctx, `SELECT value FROM server_state WHERE key='server.spec_version'`).Scan(&existing)
		if err == nil {
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("read server spec version: %w", err)
		}
		now := time.Now().UTC().Format(time.RFC3339Nano)
		var result sql.Result
		switch strings.ToLower(strings.TrimSpace(s.driver)) {
		case "mysql", "mariadb":
			result, err = tx.ExecContext(ctx, `INSERT IGNORE INTO server_state(key,value,updated_at) VALUES('server.spec_version',?,?)`, version, now)
		case "sqlserver", "mssql":
			result, err = tx.ExecContext(ctx, `INSERT INTO server_state(key,value,updated_at) SELECT 'server.spec_version',?,? WHERE NOT EXISTS (SELECT 1 FROM server_state WITH (UPDLOCK,HOLDLOCK) WHERE key='server.spec_version')`, version, now)
		default:
			result, err = tx.ExecContext(ctx, `INSERT INTO server_state(key,value,updated_at) VALUES('server.spec_version',?,?) ON CONFLICT(key) DO NOTHING`, version, now)
		}
		if err != nil {
			return fmt.Errorf("write server spec version: %w", err)
		}
		if _, err := result.RowsAffected(); err != nil {
			return fmt.Errorf("confirm server spec version write: %w", err)
		}
		return nil
	})
}

func (s *Store) usesRemoteClusterDatabase() bool {
	if s == nil {
		return false
	}
	if s.clusterDatabase {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(s.driver)) {
	case "postgres", "postgresql", "mysql", "mariadb", "sqlserver", "mssql":
		return true
	default:
		return false
	}
}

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
			securityAllowlistSchema("srv_security_allowlist"),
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
			`CREATE TABLE IF NOT EXISTS replication_sequence (
				id INTEGER PRIMARY KEY, seq BIGINT NOT NULL
			)`,
			`CREATE TABLE IF NOT EXISTS outbox (
				seq BIGINT NOT NULL, idx INTEGER NOT NULL, event TEXT NOT NULL,
				created_at VARCHAR(40) NOT NULL, PRIMARY KEY(seq,idx)
			)`,
			`CREATE TABLE IF NOT EXISTS replica_acks (
				node_id VARCHAR(255) NOT NULL, replica VARCHAR(255) NOT NULL,
				acked_seq BIGINT, updated_at VARCHAR(40) NOT NULL,
				PRIMARY KEY(node_id,replica)
			)`,
		)
	} else {
		queries = append(queries, securityAllowlistSchema("security_allowlist"))
	}

	for _, query := range queries {
		ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
		_, err := s.execSchemaStatement(ctx, s.serverWriteDB, query)
		cancel()
		if err != nil {
			return fmt.Errorf("failed to execute schema statement %q: %w", query, err)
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
			updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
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
			token_hash  TEXT NOT NULL UNIQUE,
			admin_id    INTEGER NOT NULL,
			ip_address  TEXT NOT NULL DEFAULT '',
			user_agent  TEXT,
			created_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			expires_at  INTEGER NOT NULL,
			last_active INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			auth_source TEXT NOT NULL DEFAULT '',
			source TEXT NOT NULL DEFAULT 'local',
			idp_sid TEXT,
			idp_sub TEXT,
			auth_method TEXT NOT NULL DEFAULT 'password' CHECK (auth_method IN ('password', 'server_token', 'passkey')),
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
		`CREATE TABLE IF NOT EXISTS server_state (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1, updated_at TEXT NOT NULL)`,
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
			id TEXT PRIMARY KEY, breach_id TEXT NOT NULL REFERENCES compliance_breaches(id) ON DELETE NO ACTION,
			event TEXT NOT NULL, old_status TEXT NOT NULL DEFAULT '', new_status TEXT NOT NULL DEFAULT '',
			details TEXT NOT NULL DEFAULT '', actor TEXT NOT NULL, created_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_compliance_breach_events_breach ON compliance_breach_events(breach_id, created_at)`,
		`CREATE TABLE IF NOT EXISTS compliance_reports (
			id TEXT PRIMARY KEY, status TEXT NOT NULL, standard TEXT NOT NULL DEFAULT '',
			snapshot TEXT NOT NULL, created_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS breach_notifications (
			breach_id TEXT NOT NULL REFERENCES compliance_breaches(id) ON DELETE NO ACTION, user_id INTEGER NOT NULL,
			status TEXT NOT NULL, queued_at TEXT NOT NULL, sent_at TEXT, error TEXT NOT NULL DEFAULT '',
			PRIMARY KEY(breach_id,user_id)
		)`,
	}
	for _, query := range serverConfigTables {
		ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
		_, err := s.execSchemaStatement(ctx, s.serverWriteDB, query)
		cancel()
		if err != nil {
			return fmt.Errorf("failed to execute server config schema statement %q: %w", query, err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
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
	if s.usesRemoteClusterDatabase() {
		ctx, cancel = context.WithTimeout(context.Background(), queryTimeout)
		_, err = s.execSchemaStatement(ctx, s.serverWriteDB, `INSERT INTO replication_sequence(id,seq) VALUES(1,0) ON CONFLICT(id) DO NOTHING`)
		cancel()
		if err != nil {
			return fmt.Errorf("failed to initialize primary replication sequence: %w", err)
		}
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
	for _, query := range []string{
		`CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_category ON audit_log(category)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor_type, actor_id)`,
	} {
		if s.schemaPhase != 0 && s.schemaPhase != 4 {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
		_, err := s.execSchemaStatement(ctx, s.serverWriteDB, query)
		cancel()
		if err != nil {
			return fmt.Errorf("create audit mirror index: %w", err)
		}
	}
	return nil
}

func (s *Store) polymorphicAccountIDDDLType(ctx context.Context) (string, error) {
	for _, table := range []string{"admins", "users"} {
		kind, err := s.schemaColumnType(ctx, s.usersWriteDB, table, "id")
		if err != nil {
			return "", fmt.Errorf("inspect %s.id type: %w", table, err)
		}
		kind = strings.ToLower(kind)
		if strings.Contains(kind, "char") || strings.Contains(kind, "text") || strings.Contains(kind, "clob") {
			if s.driver == "sqlite" || s.driver == "sqlite2" || s.driver == "sqlite3" || s.driver == "libsql" || s.driver == "turso" || s.driver == "" {
				return "TEXT", nil
			}
			return "VARCHAR(255)", nil
		}
		if !strings.Contains(kind, "int") && !strings.Contains(kind, "serial") {
			return "", fmt.Errorf("%s.id has unsupported stored key type %q", table, kind)
		}
	}
	return "INTEGER", nil
}

func (s *Store) schemaColumnType(ctx context.Context, db *sql.DB, table, column string) (string, error) {
	prefix := ""
	if driver, ok := db.Driver().(rebindingDriver); ok {
		prefix = driver.prefix
	} else if s.driver == "libsql" || s.driver == "turso" {
		if db == s.usersWriteDB {
			prefix = "usr_"
		}
	}
	table = prefix + table
	switch s.driver {
	case "sqlite", "sqlite2", "sqlite3", "libsql", "turso", "":
		rows, err := db.QueryContext(ctx, `PRAGMA table_info("`+strings.ReplaceAll(table, `"`, `""`)+`")`)
		if err != nil {
			return "", err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var cid, notNull, primary int
			var name, kind string
			var defaultValue sql.NullString
			if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primary); err != nil {
				return "", err
			}
			if strings.EqualFold(name, column) {
				return kind, nil
			}
		}
		return "", rows.Err()
	case "postgres", "postgresql":
		var kind string
		err := db.QueryRowContext(ctx, `SELECT data_type FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=? AND column_name=?`, table, column).Scan(&kind)
		return kind, err
	case "mysql", "mariadb":
		var kind string
		err := db.QueryRowContext(ctx, `SELECT data_type FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name=? AND column_name=?`, table, column).Scan(&kind)
		return kind, err
	case "sqlserver", "mssql":
		var kind string
		err := db.QueryRowContext(ctx, `SELECT TYPE_NAME(system_type_id) FROM sys.columns WHERE object_id=OBJECT_ID(?) AND name=?`, table, column).Scan(&kind)
		return kind, err
	default:
		return "", fmt.Errorf("unsupported database driver %q", s.driver)
	}
}

// initUsersSchema initializes users.db tables
func (s *Store) initUsersSchema() error {
	queries := []string{
		// Admin accounts
		`CREATE TABLE IF NOT EXISTS admins (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL UNIQUE,
			email TEXT NOT NULL UNIQUE,
			email_verified BOOLEAN NOT NULL DEFAULT 1,
			notification_email TEXT,
			notification_email_verified BOOLEAN NOT NULL DEFAULT 0,
			password_hash TEXT NOT NULL,
			password_changed_at INTEGER,
			must_change_password INTEGER NOT NULL DEFAULT 0,
			account_status TEXT NOT NULL DEFAULT 'active',
			is_primary BOOLEAN DEFAULT 0,
			disabled BOOLEAN NOT NULL DEFAULT 0,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			last_login DATETIME,
			source TEXT NOT NULL DEFAULT 'local',
			external_id TEXT,
			groups TEXT,
			last_sync INTEGER
		)`,
		`CREATE TABLE IF NOT EXISTS replication_applied (
			id INTEGER PRIMARY KEY, seq BIGINT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS admin_security_pubkeys (
			admin_id INTEGER PRIMARY KEY,
			public_key TEXT NOT NULL,
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY(admin_id) REFERENCES admins(id) ON DELETE NO ACTION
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
			display_name TEXT,
			bio TEXT,
			role_id TEXT REFERENCES server_roles(id) ON DELETE NO ACTION,
			password_changed_at INTEGER,
			must_change_password INTEGER NOT NULL DEFAULT 0,
			account_status TEXT NOT NULL DEFAULT 'active',
			enabled BOOLEAN NOT NULL DEFAULT 1,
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
			avatar_paths TEXT NOT NULL DEFAULT '[]',
			org_visibility INTEGER NOT NULL DEFAULT 1,
			show_email INTEGER NOT NULL DEFAULT 0,
			show_activity INTEGER NOT NULL DEFAULT 1,
			show_orgs INTEGER NOT NULL DEFAULT 1,
			searchable INTEGER NOT NULL DEFAULT 1,
			source TEXT NOT NULL DEFAULT 'local',
			external_id TEXT,
			groups TEXT,
			last_sync INTEGER,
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
			FOREIGN KEY (url_id) REFERENCES urls(id) ON DELETE NO ACTION
		)`,
		`CREATE TABLE IF NOT EXISTS click_daily_stats (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			url_id INTEGER NOT NULL,
			date DATE NOT NULL,
			clicks INTEGER DEFAULT 0,
			unique_ips INTEGER DEFAULT 0,
			UNIQUE(url_id,date),
			FOREIGN KEY (url_id) REFERENCES urls(id) ON DELETE NO ACTION
		)`,
		`CREATE TABLE IF NOT EXISTS qr_codes (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			url_id INTEGER NOT NULL,
			format TEXT NOT NULL,
			size INTEGER NOT NULL,
			style TEXT,
			data BLOB NOT NULL,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (url_id) REFERENCES urls(id) ON DELETE NO ACTION
		)`,
		`CREATE TABLE IF NOT EXISTS admin_preferences (
			admin_id INTEGER PRIMARY KEY,
			preferences_json TEXT NOT NULL,
			updated_at DATETIME NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS user_preferences (
			user_id INTEGER PRIMARY KEY,
			preferences TEXT NOT NULL DEFAULT '{}',
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE NO ACTION
		)`,
		`CREATE TABLE IF NOT EXISTS user_consents (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			category TEXT NOT NULL,
			value BOOLEAN NOT NULL,
			policy_version TEXT NOT NULL,
			source TEXT NOT NULL,
			created_at DATETIME NOT NULL,
			FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE NO ACTION
		)`,
		`CREATE INDEX IF NOT EXISTS idx_user_consents_owner_created ON user_consents(user_id, created_at, id)`,
		`CREATE TABLE IF NOT EXISTS privacy_requests (
			id TEXT PRIMARY KEY,
			kind TEXT NOT NULL CHECK(kind IN ('export','delete')),
			user_id INTEGER,
			subject_ref TEXT NOT NULL,
			status TEXT NOT NULL CHECK(status IN ('queued','processing','ready','completed','failed','cancelled','expired')),
			active_key TEXT NOT NULL UNIQUE,
			attempts INTEGER NOT NULL DEFAULT 0,
			claimed_at INTEGER,
			claimed_by TEXT,
			error_code TEXT,
			file_path TEXT,
			file_size INTEGER,
			run_after INTEGER NOT NULL,
			status_hash TEXT,
			status_expires_at INTEGER,
			status_used_at INTEGER,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			finished_at INTEGER
		)`,
		`CREATE INDEX IF NOT EXISTS idx_privacy_requests_user ON privacy_requests(user_id,created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_privacy_requests_claim ON privacy_requests(status,run_after)`,
		`CREATE TABLE IF NOT EXISTS privacy_cleanup_outbox (
			id TEXT PRIMARY KEY,
			request_id TEXT NOT NULL,
			subject_ref TEXT NOT NULL,
			target_kind TEXT NOT NULL CHECK (target_kind IN ('database', 'file', 'provider')),
			target TEXT NOT NULL,
			action TEXT NOT NULL,
			reference_enc TEXT NOT NULL,
			attempts INTEGER NOT NULL DEFAULT 0,
			next_attempt_at INTEGER NOT NULL,
			last_error_code TEXT,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS privacy_subjects (
			subject_ref TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL UNIQUE,
			created_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS user_reauthentication_proofs (
			user_id INTEGER NOT NULL,
			credential_fingerprint TEXT NOT NULL,
			proof_hash TEXT NOT NULL UNIQUE,
			expires_at TEXT NOT NULL,
			created_at TEXT NOT NULL,
			PRIMARY KEY(user_id,credential_fingerprint)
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
			FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE NO ACTION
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
			FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE NO ACTION
		)`,

		// Organization members
		`CREATE TABLE IF NOT EXISTS org_members (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			org_id INTEGER NOT NULL,
			user_id INTEGER NOT NULL,
			role TEXT NOT NULL DEFAULT 'member',
			joined_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(org_id, user_id),
			FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE NO ACTION,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE NO ACTION
		)`,

		// Custom domains (PART 36)
		`CREATE TABLE IF NOT EXISTS custom_domains (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			owner_type TEXT NOT NULL,
			owner_id INTEGER NOT NULL,
			target_type TEXT NOT NULL DEFAULT '',
			target_id TEXT,
			domain TEXT NOT NULL UNIQUE,
			is_apex BOOLEAN DEFAULT 0,
			is_wildcard BOOLEAN DEFAULT 0,
			web_enabled BOOLEAN NOT NULL DEFAULT 1,
			cover_subdomains BOOLEAN NOT NULL DEFAULT 1,
			parent_id INTEGER,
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
			domain_id INTEGER,
			domain_name TEXT NOT NULL DEFAULT '',
			action TEXT NOT NULL,
			actor_type TEXT NOT NULL,
			actor_id INTEGER,
			details TEXT,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (domain_id) REFERENCES custom_domains(id) ON DELETE NO ACTION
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
		// invites (PART 35). SHA-256 hashed at rest; admin invites may not expire.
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
			expires_at INTEGER,
			max_uses INTEGER NOT NULL DEFAULT 1,
			use_count INTEGER NOT NULL DEFAULT 0,
			revoked INTEGER NOT NULL DEFAULT 0,
			used_at INTEGER,
			used_by INTEGER,
			FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE NO ACTION
		)`,
		`CREATE TABLE IF NOT EXISTS delivery_views (
			id_hash TEXT PRIMARY KEY,
			owner_type TEXT NOT NULL,
			owner_id INTEGER NOT NULL,
			value_enc TEXT NOT NULL,
			page_path TEXT NOT NULL,
			expires_at INTEGER NOT NULL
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

		// TOTP secrets are shared by admins and users through user_type/user_id.
		`CREATE TABLE IF NOT EXISTS totp_secrets (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_type TEXT NOT NULL,
			user_id INTEGER NOT NULL,
			secret TEXT NOT NULL,
			state TEXT NOT NULL DEFAULT 'pending_setup' CHECK (state IN ('pending_setup','pending_ack','active')),
			pending_expires_at INTEGER,
			created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			last_used INTEGER,
			UNIQUE(user_type, user_id)
		)`,
		// Recovery keys are shared by TOTP and passkey accounts.
		`CREATE TABLE IF NOT EXISTS recovery_keys (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_type TEXT NOT NULL,
			user_id INTEGER NOT NULL,
			set_id TEXT NOT NULL,
			key_hash TEXT NOT NULL UNIQUE,
			state TEXT NOT NULL DEFAULT 'pending_ack' CHECK (state IN ('pending_ack','active')),
			used_at INTEGER,
			created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
		)`,
		// Canonical passkeys preserve the complete WebAuthn credential payload.
		`CREATE TABLE IF NOT EXISTS passkeys (
			id TEXT PRIMARY KEY,
			credential_id TEXT NOT NULL UNIQUE,
			user_type TEXT NOT NULL,
			user_id INTEGER NOT NULL,
			name TEXT NOT NULL,
			public_key TEXT NOT NULL,
			sign_count INTEGER NOT NULL DEFAULT 0,
			transports TEXT,
			aaguid TEXT,
			rp_id TEXT NOT NULL,
			credential_json TEXT NOT NULL,
			state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('pending_ack','active','unreadable')),
			pending_expires_at INTEGER,
			created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			last_used INTEGER
		)`,
		`CREATE TABLE IF NOT EXISTS webauthn_users (
			user_type TEXT NOT NULL,
			user_id INTEGER NOT NULL,
			rp_id TEXT NOT NULL,
			user_handle TEXT NOT NULL UNIQUE,
			created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			PRIMARY KEY (user_type,user_id,rp_id)
		)`,
		`CREATE TABLE IF NOT EXISTS webauthn_challenges (
			id TEXT PRIMARY KEY,
			purpose TEXT NOT NULL CHECK (purpose IN ('register','login','reauth')),
			user_type TEXT,
			user_id INTEGER,
			binding TEXT,
			challenge TEXT NOT NULL,
			rp_id TEXT NOT NULL,
			origin TEXT NOT NULL,
			session_data TEXT NOT NULL,
			expires_at INTEGER NOT NULL,
			used_at INTEGER
		)`,
		`CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires ON webauthn_challenges(expires_at)`,
		`CREATE TABLE IF NOT EXISTS reauth_proofs (
			id TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL,
			binding TEXT NOT NULL,
			expires_at INTEGER NOT NULL,
			used_at INTEGER
		)`,
		`CREATE INDEX IF NOT EXISTS idx_reauth_proofs_user ON reauth_proofs(user_id)`,
		`CREATE TABLE IF NOT EXISTS recovery_acknowledgements (
			id_hash TEXT PRIMARY KEY,
			user_type TEXT NOT NULL,
			user_id INTEGER NOT NULL,
			credential_kind TEXT NOT NULL CHECK (credential_kind IN ('totp','passkey')),
			credential_id TEXT NOT NULL,
			set_id TEXT NOT NULL,
			set_digest TEXT NOT NULL,
			expires_at INTEGER NOT NULL,
			used_at INTEGER
		)`,

		// User sessions (spec lines 12355-12366) — regular user sessions in users.db
		`CREATE TABLE IF NOT EXISTS user_sessions (
			id          TEXT PRIMARY KEY,
			token_hash  TEXT NOT NULL UNIQUE,
			user_id     INTEGER NOT NULL,
			ip_address  TEXT NOT NULL DEFAULT '',
			user_agent  TEXT,
			created_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			expires_at  INTEGER NOT NULL,
			last_active INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			auth_source TEXT NOT NULL DEFAULT '',
			source TEXT NOT NULL DEFAULT 'local',
			idp_sid TEXT,
			idp_sub TEXT,
			saml_name_id TEXT NOT NULL DEFAULT '',
			saml_session_index TEXT NOT NULL DEFAULT ''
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
		`CREATE TABLE IF NOT EXISTS user_activity (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			event_type TEXT NOT NULL,
			result TEXT NOT NULL,
			created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
		)`,
		`CREATE INDEX IF NOT EXISTS idx_user_activity_user ON user_activity(user_id,event_type,created_at DESC)`,
		`CREATE TABLE IF NOT EXISTS user_api_daily_counts (
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			day TEXT NOT NULL,
			requests INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY(user_id,day)
		)`,
		`CREATE TABLE IF NOT EXISTS user_activity (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			event_type TEXT NOT NULL,
			result TEXT NOT NULL,
			created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
		)`,
		`CREATE INDEX IF NOT EXISTS idx_user_activity_user ON user_activity(user_id,event_type,created_at DESC)`,
		`CREATE TABLE IF NOT EXISTS user_api_daily_counts (
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			day TEXT NOT NULL,
			requests INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY(user_id,day)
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
		if strings.Contains(query, "user_type TEXT") && strings.Contains(query, "user_id INTEGER") {
			ownerIDType, typeErr := s.polymorphicAccountIDDDLType(ctx)
			if typeErr != nil {
				cancel()
				return fmt.Errorf("resolve polymorphic account ID type: %w", typeErr)
			}
			query = strings.ReplaceAll(query, "user_id INTEGER", "user_id "+ownerIDType)
		}
		_, err := s.execSchemaStatement(ctx, s.usersWriteDB, query)
		cancel()
		if err != nil {
			return fmt.Errorf("failed to execute users schema statement %q: %w", query, err)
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
		`CREATE INDEX IF NOT EXISTS idx_recovery_keys_user_id ON recovery_keys(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_user_sessions_user_id ON user_sessions(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_user_sessions_expires ON user_sessions(expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(user_type, user_id)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_passkeys_credential_id ON passkeys(credential_id)`,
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

	for _, query := range []string{
		`CREATE INDEX IF NOT EXISTS idx_privacy_cleanup_outbox_due ON privacy_cleanup_outbox(next_attempt_at)`,
		`CREATE INDEX IF NOT EXISTS idx_privacy_cleanup_outbox_request ON privacy_cleanup_outbox(request_id)`,
		`CREATE INDEX IF NOT EXISTS idx_recovery_keys_user ON recovery_keys(user_type,user_id,set_id)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_privacy_subjects_ref ON privacy_subjects(subject_ref)`,
		`CREATE INDEX IF NOT EXISTS idx_user_sessions_idp ON user_sessions(source,idp_sid,idp_sub)`,
		`CREATE INDEX IF NOT EXISTS idx_security_ip_blocks_released_expiry ON security_ip_blocks(released_at,expires_at)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_admins_source_external ON admins(source, external_id) WHERE external_id IS NOT NULL`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_source_external ON users(source, external_id) WHERE external_id IS NOT NULL`,
		`CREATE INDEX IF NOT EXISTS idx_users_org_visibility ON users(visibility, org_visibility)`,
		`CREATE INDEX IF NOT EXISTS idx_users_role_id ON users(role_id)`,
	} {
		ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
		_, err := s.execSchemaStatement(ctx, s.usersWriteDB, query)
		cancel()
		if err != nil {
			return fmt.Errorf("failed to create user schema index: %w", err)
		}
	}
	return nil
}

func (s *Store) SetMFAEncryptionKey(key []byte) error {
	if len(key) != appcrypto.KeySize {
		return fmt.Errorf("MFA encryption key must be %d bytes", appcrypto.KeySize)
	}
	s.mfaKeyMu.Lock()
	s.mfaEncryptionKey = append(s.mfaEncryptionKey[:0], key...)
	s.mfaKeyMu.Unlock()
	return nil
}
