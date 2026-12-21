package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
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
	UsersDB               DatabaseAccess
	serverWriteDB         *sql.DB
	usersWriteDB          *sql.DB
	driver                string // normalised driver name: sqlite, postgres, mysql, sqlserver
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
	premigrationBackupDir string
	schemaPhase           int
	mfaKeyMu              sync.RWMutex
	mfaEncryptionKey      []byte
	rotationHealth        *rotationHealthState
	replication           *ReplicationService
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
var schemaIdentifierPattern = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
var premigrationTablePattern = regexp.MustCompile(`^([a-z_][a-z0-9_]*)_premigration_([0-9]{8}T[0-9]{6}Z)$`)
var premigrationFilePattern = regexp.MustCompile(`^([a-zA-Z0-9._-]+)\.([0-9]{8}T[0-9]{6}Z)\.db$`)

const premigrationRetention = 7 * 24 * time.Hour

func premigrationStamp(now time.Time) string {
	return now.UTC().Format("20060102T150405Z")
}

func sqlStringLiteral(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

func uniquePremigrationStamp(ctx context.Context, exists func(string) (bool, error)) (string, error) {
	for {
		stamp := premigrationStamp(time.Now())
		found, err := exists(stamp)
		if err != nil || !found {
			return stamp, err
		}
		nextSecond := time.Now().UTC().Truncate(time.Second).Add(time.Second)
		timer := time.NewTimer(time.Until(nextSecond))
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", ctx.Err()
		case <-timer.C:
		}
	}
}

func tableRowCount(ctx context.Context, db *sql.DB, table string) (int64, error) {
	if !schemaIdentifierPattern.MatchString(table) {
		return 0, fmt.Errorf("invalid table name %q", table)
	}
	var count int64
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

func (s *Store) takePremigrationSnapshot(ctx context.Context, db *sql.DB, role DBRole, table string) error {
	if !schemaIdentifierPattern.MatchString(table) {
		return fmt.Errorf("invalid table name %q", table)
	}
	if s.driver == "libsql" || s.driver == "turso" {
		return s.takeLibSQLPremigrationSnapshot(ctx, db, table)
	}
	if s.driver != "" && s.driver != "sqlite" && s.driver != "sqlite2" && s.driver != "sqlite3" {
		return nil
	}
	if strings.TrimSpace(s.premigrationBackupDir) == "" {
		return errors.New("pre-migration backup directory is not configured")
	}
	fileName := string(role) + ".db"
	if role == ServerRole && s.serverDatabasePath != "" {
		fileName = filepath.Base(s.serverDatabasePath)
	}
	if role == UsersRole && s.usersDatabasePath != "" {
		fileName = filepath.Base(s.usersDatabasePath)
	}
	premigrationDir := filepath.Join(s.premigrationBackupDir, "premigration")
	if err := os.MkdirAll(premigrationDir, 0o700); err != nil {
		return fmt.Errorf("create pre-migration snapshot directory: %w", err)
	}
	if err := os.Chmod(premigrationDir, 0o700); err != nil {
		return fmt.Errorf("set pre-migration snapshot directory mode: %w", err)
	}
	stamp, err := uniquePremigrationStamp(ctx, func(candidate string) (bool, error) {
		_, err := os.Lstat(filepath.Join(premigrationDir, fileName+"."+candidate+".db"))
		if err == nil {
			return true, nil
		}
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("inspect pre-migration snapshot path: %w", err)
	})
	if err != nil {
		return fmt.Errorf("select pre-migration snapshot timestamp: %w", err)
	}
	snapshotPath := filepath.Join(premigrationDir, fileName+"."+stamp+".db")
	expectedRows, err := tableRowCount(ctx, db, table)
	if err != nil {
		return fmt.Errorf("count %s before snapshot: %w", table, err)
	}
	if _, err := db.ExecContext(ctx, `VACUUM INTO `+sqlStringLiteral(snapshotPath)); err != nil {
		return fmt.Errorf("create %s pre-migration snapshot: %w", table, err)
	}
	if err := os.Chmod(snapshotPath, 0o600); err != nil {
		return fmt.Errorf("set %s pre-migration snapshot mode: %w", table, err)
	}
	snapshotDB, err := openSQLite(snapshotPath)
	if err != nil {
		return fmt.Errorf("open %s pre-migration snapshot for verification: %w", table, err)
	}
	defer func() { _ = snapshotDB.Close() }()
	var integrity string
	if err := snapshotDB.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&integrity); err != nil {
		return fmt.Errorf("check %s pre-migration snapshot integrity: %w", table, err)
	}
	if integrity != "ok" {
		return fmt.Errorf("check %s pre-migration snapshot integrity: %s", table, integrity)
	}
	actualRows, err := tableRowCount(ctx, snapshotDB, table)
	if err != nil {
		return fmt.Errorf("count %s in pre-migration snapshot: %w", table, err)
	}
	if actualRows != expectedRows {
		return fmt.Errorf("verify %s pre-migration snapshot row count: copied %d of %d rows", table, actualRows, expectedRows)
	}
	return nil
}

func (s *Store) takeLibSQLPremigrationSnapshot(ctx context.Context, db *sql.DB, table string) error {
	if !schemaIdentifierPattern.MatchString(table) {
		return fmt.Errorf("invalid table name %q", table)
	}
	expectedRows, err := tableRowCount(ctx, db, table)
	if err != nil {
		return fmt.Errorf("count %s before snapshot: %w", table, err)
	}
	stamp, err := uniquePremigrationStamp(ctx, func(candidate string) (bool, error) {
		var count int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table+"_premigration_"+candidate).Scan(&count); err != nil {
			return false, fmt.Errorf("check libSQL snapshot name: %w", err)
		}
		return count > 0, nil
	})
	if err != nil {
		return fmt.Errorf("select libSQL pre-migration snapshot timestamp: %w", err)
	}
	snapshotTable := table + "_premigration_" + stamp
	if _, err := db.ExecContext(ctx, `CREATE TABLE `+snapshotTable+` AS SELECT * FROM `+table); err != nil {
		return fmt.Errorf("create %s pre-migration snapshot: %w", table, err)
	}
	actualRows, err := tableRowCount(ctx, db, snapshotTable)
	if err != nil {
		return fmt.Errorf("count %s pre-migration snapshot: %w", table, err)
	}
	if actualRows != expectedRows {
		return fmt.Errorf("verify %s pre-migration snapshot row count: copied %d of %d rows", table, actualRows, expectedRows)
	}
	return nil
}

// CleanupPremigrationSnapshots removes snapshots older than seven days from local and libSQL stores.
func (s *Store) CleanupPremigrationSnapshots(ctx context.Context, now time.Time) (int, error) {
	if s == nil {
		return 0, nil
	}
	cutoff := now.UTC().Add(-premigrationRetention)
	removed := 0
	if s.driver == "libsql" || s.driver == "turso" {
		for _, db := range []*sql.DB{s.serverWriteDB, s.usersWriteDB} {
			if db == nil {
				continue
			}
			rows, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table'`)
			if err != nil {
				return removed, fmt.Errorf("list libSQL pre-migration snapshots: %w", err)
			}
			var tables []string
			for rows.Next() {
				var name string
				if err := rows.Scan(&name); err != nil {
					_ = rows.Close()
					return removed, fmt.Errorf("read libSQL table name: %w", err)
				}
				match := premigrationTablePattern.FindStringSubmatch(name)
				if len(match) != 3 {
					continue
				}
				createdAt, err := time.Parse("20060102T150405Z", match[2])
				if err != nil || !createdAt.Before(cutoff) {
					continue
				}
				tables = append(tables, name)
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return removed, fmt.Errorf("iterate libSQL table names: %w", err)
			}
			if err := rows.Close(); err != nil {
				return removed, fmt.Errorf("close libSQL table list: %w", err)
			}
			for _, table := range tables {
				if _, err := db.ExecContext(ctx, `DROP TABLE `+table); err != nil {
					return removed, fmt.Errorf("drop expired libSQL pre-migration snapshot %s: %w", table, err)
				}
				removed++
			}
		}
		return removed, nil
	}
	if strings.TrimSpace(s.premigrationBackupDir) == "" {
		return 0, nil
	}
	premigrationDir := filepath.Join(s.premigrationBackupDir, "premigration")
	entries, err := os.ReadDir(premigrationDir)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("list pre-migration snapshots: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		match := premigrationFilePattern.FindStringSubmatch(entry.Name())
		if len(match) != 3 {
			continue
		}
		createdAt, err := time.Parse("20060102T150405Z", match[2])
		if err != nil || !createdAt.Before(cutoff) {
			continue
		}
		if err := os.Remove(filepath.Join(premigrationDir, entry.Name())); err != nil {
			return removed, fmt.Errorf("remove expired pre-migration snapshot %s: %w", entry.Name(), err)
		}
		removed++
	}
	return removed, nil
}

// execSchemaStatement makes MySQL's CREATE INDEX operation idempotent, since
// that dialect does not support CREATE INDEX IF NOT EXISTS.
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
	defer func() { s.schemaPhase = 0 }()
	for phase := 1; phase <= 4; phase++ {
		s.schemaPhase = phase
		if err := s.initServerSchema(); err != nil {
			return fmt.Errorf("server.db schema phase %d failed: %w", phase, err)
		}
		if err := s.initUsersSchema(); err != nil {
			return fmt.Errorf("users.db schema phase %d failed: %w", phase, err)
		}
		if phase == 2 && s.usesRemoteClusterDatabase() {
			ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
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
		if phase == 2 {
			ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
			err := s.EnsureColumn(ctx, s.UsersDB, "invites", "username", "TEXT NOT NULL DEFAULT ''")
			cancel()
			if err != nil {
				return fmt.Errorf("failed to add invites.username: %w", err)
			}
		}
		if phase == 3 {
			if err := s.migrateSessionPasswordRestrictions(context.Background()); err != nil {
				return fmt.Errorf("password restriction migration failed: %w", err)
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
			ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
			_, err := s.UsersDB.ExecContext(ctx, `UPDATE invites SET max_uses = 1 WHERE kind IN (?, ?, ?) AND max_uses != 1`, "user_registration", "org_membership", "org_creation")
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
		}
	}
	return nil
}

func (s *Store) migrateSessionPasswordRestrictions(ctx context.Context) error {
	for _, migration := range []struct {
		sessionDB    *sql.DB
		accountDB    *sql.DB
		sessionTable string
		accountTable string
		accountKey   string
	}{
		{s.serverWriteDB, s.usersWriteDB, "admin_sessions", "admins", "admin_id"},
		{s.usersWriteDB, s.usersWriteDB, "user_sessions", "users", "user_id"},
	} {
		exists, err := s.schemaColumnExists(ctx, migration.sessionDB, migration.sessionTable, "must_change_password")
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		rows, err := migration.sessionDB.QueryContext(ctx, `SELECT DISTINCT `+migration.accountKey+` FROM `+migration.sessionTable+` WHERE must_change_password=1`)
		if err != nil {
			return fmt.Errorf("read legacy %s password restrictions: %w", migration.sessionTable, err)
		}
		var accountIDs []int64
		for rows.Next() {
			var accountID int64
			if err := rows.Scan(&accountID); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scan legacy %s password restriction: %w", migration.sessionTable, err)
			}
			accountIDs = append(accountIDs, accountID)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close legacy %s password restrictions: %w", migration.sessionTable, err)
		}
		for _, accountID := range accountIDs {
			if _, err := migration.accountDB.ExecContext(ctx, `UPDATE `+migration.accountTable+` SET must_change_password=1 WHERE id=?`, accountID); err != nil {
				return fmt.Errorf("migrate legacy %s password restrictions: %w", migration.sessionTable, err)
			}
		}
		if _, err := migration.sessionDB.ExecContext(ctx, `UPDATE `+migration.sessionTable+` SET must_change_password=0`); err != nil {
			return fmt.Errorf("clear legacy %s password restrictions: %w", migration.sessionTable, err)
		}
	}
	for _, table := range []string{"admins", "users"} {
		exists, err := s.schemaColumnExists(ctx, s.usersWriteDB, table, "password_temporary")
		if err != nil {
			return fmt.Errorf("inspect legacy %s password flag: %w", table, err)
		}
		if exists {
			if _, err := s.usersWriteDB.ExecContext(ctx, `UPDATE `+table+` SET must_change_password=1 WHERE password_temporary=1`); err != nil {
				return fmt.Errorf("migrate legacy %s password flag: %w", table, err)
			}
		}
		rows, err := s.usersWriteDB.QueryContext(ctx, `SELECT id,password_changed_at FROM `+table+` WHERE password_changed_at IS NOT NULL`)
		if err != nil {
			return fmt.Errorf("read %s password timestamps: %w", table, err)
		}
		type timestampRow struct {
			id    int64
			value any
		}
		var timestamps []timestampRow
		for rows.Next() {
			var row timestampRow
			if err := rows.Scan(&row.id, &row.value); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scan %s password timestamp: %w", table, err)
			}
			timestamps = append(timestamps, row)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close %s password timestamps: %w", table, err)
		}
		for _, row := range timestamps {
			var unix int64
			switch value := row.value.(type) {
			case int64:
				unix = value
			case int:
				unix = int64(value)
			case time.Time:
				unix = value.UTC().Unix()
			case []byte:
				unix, err = parseLegacyPasswordTimestamp(string(value))
			case string:
				unix, err = parseLegacyPasswordTimestamp(value)
			default:
				err = fmt.Errorf("unsupported timestamp type %T", row.value)
			}
			if err != nil {
				return fmt.Errorf("convert %s password timestamp for account %d: %w", table, row.id, err)
			}
			if _, err := s.usersWriteDB.ExecContext(ctx, `UPDATE `+table+` SET password_changed_at=? WHERE id=?`, unix, row.id); err != nil {
				return fmt.Errorf("save %s password timestamp for account %d: %w", table, row.id, err)
			}
		}
	}
	return nil
}

func parseLegacyPasswordTimestamp(value string) (int64, error) {
	if parsed, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64); err == nil {
		return parsed, nil
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05.999999999 -0700 MST", "2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05"} {
		if parsed, err := time.Parse(layout, strings.TrimSpace(value)); err == nil {
			return parsed.UTC().Unix(), nil
		}
	}
	return 0, fmt.Errorf("unrecognized legacy timestamp")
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
	if err := s.takePremigrationSnapshot(ctx, s.serverWriteDB, ServerRole, "audit_log"); err != nil {
		return fmt.Errorf("snapshot audit_log before schema rebuild: %w", err)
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
	if s.schemaPhase == 0 {
		for _, query := range []string{
			`CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp)`,
			`CREATE INDEX IF NOT EXISTS idx_audit_category ON audit_log(category)`,
			`CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor_type, actor_id)`,
		} {
			if _, err := tx.ExecContext(ctx, query); err != nil {
				return fmt.Errorf("create canonical audit index: %w", err)
			}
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
			updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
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
	if _, migrationErr = s.execSchemaStatement(context.Background(), s.serverWriteDB, `UPDATE admin_sessions SET source=auth_source WHERE auth_source<>'' AND source='local'`); migrationErr != nil {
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
	_, migrationErr = s.execSchemaStatement(ctx, s.serverWriteDB, `UPDATE security_thanks SET credit_pref=CASE WHEN credit LIKE 'Anonymous Researcher #%' THEN 'anon' WHEN handle<>'' THEN 'handle' ELSE 'name' END WHERE credit_pref=''`)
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

// initUsersSchema initializes users.db tables
func (s *Store) initUsersSchema() error {
	queries := []string{
		// Admin accounts
		`CREATE TABLE IF NOT EXISTS admins (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL UNIQUE,
			email TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			password_changed_at INTEGER,
			must_change_password INTEGER NOT NULL DEFAULT 0,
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
			password_changed_at INTEGER,
			must_change_password INTEGER NOT NULL DEFAULT 0,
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
		`CREATE TABLE IF NOT EXISTS privacy_schema_migrations (
			source_table TEXT PRIMARY KEY,
			completed_at INTEGER NOT NULL
		)`,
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
			idp_id_token TEXT,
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
		`ALTER TABLE admins ADD COLUMN password_changed_at INTEGER`,
		`ALTER TABLE admins ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE admins ADD COLUMN disabled BOOLEAN NOT NULL DEFAULT 0`,
		`ALTER TABLE users ADD COLUMN password_changed_at INTEGER`,
		`ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE users ADD COLUMN deleted_at DATETIME`,
		`ALTER TABLE users ADD COLUMN purge_after DATETIME`,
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
		`ALTER TABLE privacy_subjects ADD COLUMN subject_ref TEXT`,
		`ALTER TABLE api_tokens ADD COLUMN token_prefix TEXT`,
		`ALTER TABLE tokens ADD COLUMN saml_source TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE tokens ADD COLUMN saml_name_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE tokens ADD COLUMN saml_session_index TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE invites ADD COLUMN label TEXT NOT NULL DEFAULT ''`,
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
	for _, column := range []struct{ name, definition string }{
		{"target_kind", "TEXT NOT NULL DEFAULT ''"},
		{"target", "TEXT NOT NULL DEFAULT ''"},
		{"reference_enc", "TEXT NOT NULL DEFAULT ''"},
		{"next_attempt_at", "INTEGER NOT NULL DEFAULT 0"},
		{"last_error_code", "TEXT"},
	} {
		if err := s.EnsureColumn(context.Background(), s.UsersDB, "privacy_cleanup_outbox", column.name, column.definition); err != nil {
			return fmt.Errorf("add canonical privacy cleanup outbox column %s: %w", column.name, err)
		}
	}
	if _, err := s.execSchemaStatement(context.Background(), s.usersWriteDB, `CREATE INDEX IF NOT EXISTS idx_privacy_cleanup_outbox_due ON privacy_cleanup_outbox(next_attempt_at)`); err != nil {
		return fmt.Errorf("create privacy cleanup due index: %w", err)
	}
	if _, err := s.execSchemaStatement(context.Background(), s.usersWriteDB, `CREATE INDEX IF NOT EXISTS idx_privacy_cleanup_outbox_request ON privacy_cleanup_outbox(request_id)`); err != nil {
		return fmt.Errorf("create privacy cleanup request index: %w", err)
	}
	if err := s.EnsureColumn(context.Background(), s.UsersDB, "totp_secrets", "state", `TEXT NOT NULL DEFAULT 'pending_setup'`); err != nil {
		return fmt.Errorf("add canonical TOTP state: %w", err)
	}
	if err := s.EnsureColumn(context.Background(), s.UsersDB, "totp_secrets", "pending_expires_at", "INTEGER"); err != nil {
		return fmt.Errorf("add canonical TOTP expiry: %w", err)
	}
	if s.schemaPhase == 0 || s.schemaPhase == 3 {
		if err := s.migrateLegacyTOTPState(context.Background()); err != nil {
			return fmt.Errorf("migrate TOTP state: %w", err)
		}
		if err := s.migrateLegacyRecoveryKeys(context.Background()); err != nil {
			return fmt.Errorf("migrate legacy recovery keys: %w", err)
		}
	}
	if _, err := s.execSchemaStatement(context.Background(), s.usersWriteDB, `CREATE INDEX IF NOT EXISTS idx_recovery_keys_user ON recovery_keys(user_type,user_id,set_id)`); err != nil {
		return fmt.Errorf("create canonical recovery-key index: %w", err)
	}
	if s.schemaPhase == 0 || s.schemaPhase == 3 {
		if err := s.migrateLegacyTOTPRecoveryKeys(context.Background()); err != nil {
			return fmt.Errorf("migrate legacy TOTP recovery keys: %w", err)
		}
		if err := s.migratePrivacySubjects(context.Background()); err != nil {
			return fmt.Errorf("migrate privacy subject references: %w", err)
		}
		if err := s.migrateLegacyUserDataRequests(context.Background()); err != nil {
			return fmt.Errorf("migrate legacy user data requests: %w", err)
		}
	}
	if _, err := s.execSchemaStatement(context.Background(), s.usersWriteDB, `CREATE UNIQUE INDEX IF NOT EXISTS idx_privacy_subjects_ref ON privacy_subjects(subject_ref)`); err != nil {
		return fmt.Errorf("index privacy subject references: %w", err)
	}
	if _, err := s.execSchemaStatement(context.Background(), s.usersWriteDB, `UPDATE user_sessions SET source=auth_source WHERE auth_source<>'' AND source='local'`); err != nil {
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
	if s.schemaPhase == 0 || s.schemaPhase == 3 {
		for _, source := range []struct{ table, userType string }{{"admins", "admin"}, {"users", "user"}} {
			if err := s.migrateLegacyTOTPColumns(source.table, source.userType); err != nil {
				slog.Error("TOTP schema migration failed; legacy values will be retried at next start", "source_table", source.table, "error", err)
			}
		}
	}

	return nil
}

func (s *Store) migratePrivacySubjects(ctx context.Context) error {
	return s.WriteUsers(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT user_id FROM privacy_subjects WHERE subject_ref IS NULL OR subject_ref=''`)
		if err != nil {
			return fmt.Errorf("read privacy subject mappings: %w", err)
		}
		userIDs := make([]int64, 0)
		for rows.Next() {
			var userID int64
			if err := rows.Scan(&userID); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scan privacy subject mapping: %w", err)
			}
			userIDs = append(userIDs, userID)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return fmt.Errorf("read privacy subject mappings: %w", err)
		}
		for _, userID := range userIDs {
			subjectRef := uuid.NewString()
			if _, err := tx.ExecContext(ctx, `UPDATE privacy_subjects SET subject_ref=? WHERE user_id=? AND (subject_ref IS NULL OR subject_ref='')`, subjectRef, userID); err != nil {
				return fmt.Errorf("fill privacy subject reference: %w", err)
			}
		}
		return nil
	})
}

type legacyUserDataRequest struct {
	id                       string
	subjectID                string
	userID                   sql.NullInt64
	kind                     string
	status                   string
	createdAt                string
	updatedAt                string
	coolingUntil             sql.NullString
	terminalAt               sql.NullString
	expiresAt                sql.NullString
	filePath                 sql.NullString
	exportSize               int64
	errorCode                string
	retryCount               int64
	retryAfter               sql.NullString
	statusCapabilityHash     sql.NullString
	statusCapabilityExpires  sql.NullString
	statusCapabilityConsumed sql.NullString
	deletionSource           string
}

func (s *Store) migrateLegacyUserDataRequests(ctx context.Context) error {
	columns := []string{
		"id", "subject_id", "user_id", "kind", "status", "created_at", "updated_at",
		"cooling_until", "terminal_at", "expires_at", "file_path", "export_size", "error_code",
		"retry_count", "retry_after", "status_capability_hash", "status_capability_expires_at",
		"status_capability_consumed_at", "deletion_source",
	}
	for _, column := range columns {
		exists, err := s.schemaColumnExists(ctx, s.usersWriteDB, "user_data_requests", column)
		if err != nil {
			return fmt.Errorf("inspect legacy user data request column %s: %w", column, err)
		}
		if !exists {
			slog.Error("legacy privacy request migration cannot proceed", "source_table", "user_data_requests", "missing_column", column)
			return fmt.Errorf("legacy user_data_requests is missing required column %s", column)
		}
	}
	var migrated bool
	if err := s.usersWriteDB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM privacy_schema_migrations WHERE source_table='user_data_requests')`).Scan(&migrated); err != nil {
		return fmt.Errorf("check legacy privacy request migration: %w", err)
	}
	if migrated {
		return nil
	}
	return s.WriteUsers(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id,subject_id,user_id,kind,status,created_at,updated_at,cooling_until,terminal_at,expires_at,file_path,export_size,error_code,retry_count,retry_after,status_capability_hash,status_capability_expires_at,status_capability_consumed_at,deletion_source FROM user_data_requests ORDER BY created_at,id`)
		if err != nil {
			return fmt.Errorf("read legacy privacy request history: %w", err)
		}
		legacy := make([]legacyUserDataRequest, 0)
		for rows.Next() {
			var request legacyUserDataRequest
			if err := rows.Scan(&request.id, &request.subjectID, &request.userID, &request.kind, &request.status, &request.createdAt, &request.updatedAt, &request.coolingUntil, &request.terminalAt, &request.expiresAt, &request.filePath, &request.exportSize, &request.errorCode, &request.retryCount, &request.retryAfter, &request.statusCapabilityHash, &request.statusCapabilityExpires, &request.statusCapabilityConsumed, &request.deletionSource); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scan legacy privacy request: %w", err)
			}
			legacy = append(legacy, request)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return fmt.Errorf("read legacy privacy request history: %w", err)
		}
		subjectByUser := make(map[int64]string)
		for _, request := range legacy {
			if request.id == "" || request.subjectID == "" || (request.kind != "export" && request.kind != "deletion") {
				slog.Error("legacy privacy request history contains an unmappable row", "source_table", "user_data_requests", "request_id", request.id)
				return fmt.Errorf("legacy privacy request %q has an unmappable identity or kind", request.id)
			}
			kind := request.kind
			if kind == "deletion" {
				kind = "delete"
			}
			status := request.status
			if status == "completed" && (kind != "delete" || request.userID.Valid) {
				status = "failed"
				request.errorCode = "legacy_unverified_completion"
			}
			if !legacyPrivacyStatus(status) {
				slog.Error("legacy privacy request history contains an unmappable state", "source_table", "user_data_requests", "request_id", request.id, "status", status)
				return fmt.Errorf("legacy privacy request %q has unmappable status %q", request.id, status)
			}
			createdAt, err := parseLegacyPrivacyTime(request.createdAt)
			if err != nil {
				return fmt.Errorf("legacy privacy request %q has invalid created_at: %w", request.id, err)
			}
			updatedAt, err := parseLegacyPrivacyTime(request.updatedAt)
			if err != nil {
				return fmt.Errorf("legacy privacy request %q has invalid updated_at: %w", request.id, err)
			}
			subjectRef := ""
			if request.userID.Valid {
				subjectRef = subjectByUser[request.userID.Int64]
				if subjectRef == "" {
					err := tx.QueryRowContext(ctx, `SELECT subject_ref FROM privacy_subjects WHERE user_id=?`, request.userID.Int64).Scan(&subjectRef)
					if errors.Is(err, sql.ErrNoRows) {
						subjectRef = uuid.NewString()
						if _, err := tx.ExecContext(ctx, `INSERT INTO privacy_subjects(subject_ref,user_id,created_at) VALUES(?,?,?)`, subjectRef, request.userID.Int64, createdAt); err != nil {
							return fmt.Errorf("create migrated privacy subject mapping: %w", err)
						}
					} else if err != nil {
						return fmt.Errorf("read migrated privacy subject mapping: %w", err)
					}
					subjectByUser[request.userID.Int64] = subjectRef
				}
			} else {
				// The legacy per-request subject identifier is never promoted into the canonical schema.
				subjectRef = uuid.NewString()
			}
			runAfter := updatedAt
			for _, candidate := range []sql.NullString{request.retryAfter, request.coolingUntil} {
				if candidate.Valid && candidate.String != "" {
					runAfter, err = parseLegacyPrivacyTime(candidate.String)
					if err != nil {
						return fmt.Errorf("legacy privacy request %q has invalid retry/cooling time: %w", request.id, err)
					}
					break
				}
			}
			if status == "ready" && request.expiresAt.Valid && request.expiresAt.String != "" {
				runAfter, err = parseLegacyPrivacyTime(request.expiresAt.String)
				if err != nil {
					return fmt.Errorf("legacy privacy request %q has invalid export expiry: %w", request.id, err)
				}
			}
			var finishedAt any
			if request.terminalAt.Valid && request.terminalAt.String != "" {
				value, err := parseLegacyPrivacyTime(request.terminalAt.String)
				if err != nil {
					return fmt.Errorf("legacy privacy request %q has invalid terminal time: %w", request.id, err)
				}
				finishedAt = value
			} else if status != "queued" && status != "processing" {
				finishedAt = updatedAt
			}
			activeKey := subjectRef + ":" + kind + ":" + request.id
			if status == "queued" || status == "processing" {
				activeKey = subjectRef + ":" + kind
			}
			var claimedAt any
			var claimedBy any
			if status == "processing" {
				claimedAt = updatedAt
				claimedBy = "legacy-migration"
			}
			var statusHash, capabilityExpiry, capabilityUsed any
			if request.statusCapabilityHash.Valid && request.statusCapabilityHash.String != "" {
				statusHash = request.statusCapabilityHash.String
			}
			if request.statusCapabilityExpires.Valid && request.statusCapabilityExpires.String != "" {
				value, err := parseLegacyPrivacyTime(request.statusCapabilityExpires.String)
				if err != nil {
					return fmt.Errorf("legacy privacy request %q has invalid capability expiry: %w", request.id, err)
				}
				capabilityExpiry = value
			} else if statusHash != nil && finishedAt != nil {
				capabilityExpiry = finishedAt.(int64) + int64((30*24*time.Hour)/time.Second)
			}
			if request.statusCapabilityConsumed.Valid && request.statusCapabilityConsumed.String != "" {
				value, err := parseLegacyPrivacyTime(request.statusCapabilityConsumed.String)
				if err != nil {
					return fmt.Errorf("legacy privacy request %q has invalid capability use time: %w", request.id, err)
				}
				capabilityUsed = value
			}
			var filePath any
			if request.filePath.Valid && request.filePath.String != "" {
				filePath = request.filePath.String
			}
			var userID any
			if request.userID.Valid {
				userID = request.userID.Int64
			}
			var existingSubject string
			existingErr := tx.QueryRowContext(ctx, `SELECT subject_ref FROM privacy_requests WHERE id=?`, request.id).Scan(&existingSubject)
			if existingErr == nil {
				if existingSubject != subjectRef {
					return fmt.Errorf("legacy privacy request %q conflicts with existing canonical history", request.id)
				}
				continue
			}
			if !errors.Is(existingErr, sql.ErrNoRows) {
				return fmt.Errorf("check canonical privacy request %q: %w", request.id, existingErr)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO privacy_requests(id,kind,user_id,subject_ref,status,active_key,attempts,claimed_at,claimed_by,error_code,file_path,file_size,run_after,status_hash,status_expires_at,status_used_at,created_at,updated_at,finished_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, request.id, kind, userID, subjectRef, status, activeKey, request.retryCount, claimedAt, claimedBy, nullableLegacyText(request.errorCode), filePath, request.exportSize, runAfter, statusHash, capabilityExpiry, capabilityUsed, createdAt, updatedAt, finishedAt); err != nil {
				return fmt.Errorf("copy legacy privacy request %q: %w", request.id, err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO privacy_schema_migrations(source_table,completed_at) VALUES('user_data_requests',?) ON CONFLICT(source_table) DO NOTHING`, time.Now().UTC().Unix()); err != nil {
			return fmt.Errorf("record legacy privacy request migration: %w", err)
		}
		return nil
	})
}

func legacyPrivacyStatus(status string) bool {
	switch status {
	case "queued", "processing", "ready", "failed", "expired", "completed", "cancelled":
		return true
	default:
		return false
	}
}

func parseLegacyPrivacyTime(value string) (int64, error) {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return 0, err
	}
	return parsed.UTC().Unix(), nil
}

func nullableLegacyText(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func (s *Store) SetMFAEncryptionKey(key []byte) error {
	if len(key) != appcrypto.KeySize {
		return fmt.Errorf("MFA encryption key must be %d bytes", appcrypto.KeySize)
	}
	s.mfaKeyMu.Lock()
	s.mfaEncryptionKey = append(s.mfaEncryptionKey[:0], key...)
	s.mfaKeyMu.Unlock()
	for _, source := range []struct{ table, userType string }{{"admins", "admin"}, {"users", "user"}} {
		if err := s.migrateLegacyTOTPColumns(source.table, source.userType); err != nil {
			return fmt.Errorf("migrate %s MFA data: %w", source.table, err)
		}
	}
	return nil
}

func (s *Store) encryptionKeySnapshot() []byte {
	s.mfaKeyMu.RLock()
	defer s.mfaKeyMu.RUnlock()
	return append([]byte(nil), s.mfaEncryptionKey...)
}

func (s *Store) migrateLegacyTOTPState(ctx context.Context) error {
	enabledColumn, err := s.schemaColumnExists(ctx, s.usersWriteDB, "totp_secrets", "enabled")
	if err != nil || !enabledColumn {
		return err
	}
	keyVersionColumn, err := s.schemaColumnExists(ctx, s.usersWriteDB, "totp_secrets", "key_version")
	if err != nil {
		return err
	}
	return s.WriteUsers(ctx, func(tx *sql.Tx) error {
		activePredicate := "enabled<>0"
		inactivePredicate := "enabled=0"
		if s.driver == "postgres" || s.driver == "postgresql" {
			activePredicate = "enabled IS TRUE"
			inactivePredicate = "enabled IS FALSE"
		}
		if _, err := tx.ExecContext(ctx, `UPDATE totp_secrets SET state='active',pending_expires_at=NULL WHERE `+activePredicate); err != nil {
			return fmt.Errorf("mark enabled TOTP credentials active: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE totp_secrets SET state='pending_setup',pending_expires_at=COALESCE(pending_expires_at,created_at+900) WHERE `+inactivePredicate+` AND secret<>'' AND state='pending_setup'`); err != nil {
			return fmt.Errorf("mark unfinished TOTP credentials pending: %w", err)
		}
		if keyVersionColumn {
			concat := `'enc:v1:'||secret`
			switch s.driver {
			case "mysql", "mariadb":
				concat = `CONCAT('enc:v1:',secret)`
			case "sqlserver", "mssql":
				concat = `'enc:v1:'+secret`
			}
			if _, err := tx.ExecContext(ctx, `UPDATE totp_secrets SET secret=`+concat+` WHERE key_version>0 AND secret NOT LIKE 'enc:v1:%'`); err != nil {
				return fmt.Errorf("prefix legacy encrypted TOTP values: %w", err)
			}
		}
		return nil
	})
}

func (s *Store) migrationApplied(ctx context.Context, id string) (bool, error) {
	var applied bool
	err := s.usersWriteDB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE id=?)`, id).Scan(&applied)
	return applied, err
}

func (s *Store) renameUsersTable(ctx context.Context, tx *sql.Tx, from, to string) error {
	if !schemaIdentifierPattern.MatchString(from) || !schemaIdentifierPattern.MatchString(to) {
		return errors.New("MFA migration table names must be simple identifiers")
	}
	switch s.driver {
	case "mysql", "mariadb":
		_, err := tx.ExecContext(ctx, `RENAME TABLE `+s.usersTableName(from)+` TO `+s.usersTableName(to))
		return err
	case "sqlserver", "mssql":
		_, err := tx.ExecContext(ctx, `EXEC sp_rename ?, ?`, s.usersTableName(from), s.usersTableName(to))
		return err
	default:
		_, err := tx.ExecContext(ctx, `ALTER TABLE `+s.usersTableName(from)+` RENAME TO `+s.usersTableName(to))
		return err
	}
}

func (s *Store) usersTableName(table string) string {
	prefix := ""
	if driver, ok := s.usersWriteDB.Driver().(rebindingDriver); ok {
		prefix = driver.prefix
	} else if s.driver == "libsql" || s.driver == "turso" {
		prefix = "usr_"
	}
	return prefix + table
}

func recoveryKeysCanonicalDDL(table string) string {
	return `CREATE TABLE IF NOT EXISTS ` + table + ` (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_type TEXT NOT NULL,
		user_id INTEGER NOT NULL,
		set_id TEXT NOT NULL,
		key_hash TEXT NOT NULL UNIQUE,
		state TEXT NOT NULL DEFAULT 'pending_ack' CHECK (state IN ('pending_ack','active')),
		used_at INTEGER,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`
}

func (s *Store) migrateLegacyRecoveryKeys(ctx context.Context) error {
	const marker = "mfa:recovery_keys:v1"
	canonical, err := s.schemaColumnExists(ctx, s.usersWriteDB, "recovery_keys", "user_type")
	if err != nil {
		return err
	}
	stage, err := s.schemaColumnExists(ctx, s.usersWriteDB, "mfa_recovery_keys_new", "user_type")
	if err != nil {
		return err
	}
	legacyArchived, err := s.schemaColumnExists(ctx, s.usersWriteDB, "legacy_mfa_recovery_keys", "id")
	if err != nil {
		return err
	}
	applied, err := s.migrationApplied(ctx, marker)
	if err != nil {
		return err
	}
	if applied {
		if stage {
			if canonical {
				return errors.New("MFA recovery migration marker conflicts with an existing canonical table")
			}
			return s.finalizeRecoveryKeysSwap(ctx, legacyArchived)
		}
		return nil
	}
	if canonical {
		setID, err := s.schemaColumnExists(ctx, s.usersWriteDB, "recovery_keys", "set_id")
		if err != nil {
			return err
		}
		state, err := s.schemaColumnExists(ctx, s.usersWriteDB, "recovery_keys", "state")
		if err != nil {
			return err
		}
		if setID && state {
			return nil
		}
	}
	legacyColumns := []string{"id", "user_id", "key_hash", "used", "used_at", "created_at"}
	for _, column := range legacyColumns {
		exists, err := s.schemaColumnExists(ctx, s.usersWriteDB, "recovery_keys", column)
		if err != nil {
			return err
		}
		if !exists {
			slog.Error("legacy recovery-key table has an unknown schema; preserving it without migration", "source_table", "recovery_keys", "missing_column", column)
			return fmt.Errorf("legacy recovery-key table is missing required column %s", column)
		}
	}
	if err := s.takePremigrationSnapshot(ctx, s.usersWriteDB, UsersRole, "recovery_keys"); err != nil {
		return fmt.Errorf("snapshot recovery_keys before schema rebuild: %w", err)
	}
	if err := s.WriteUsers(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, recoveryKeysCanonicalDDL("mfa_recovery_keys_new"))
		return err
	}); err != nil {
		return fmt.Errorf("create staged canonical recovery-key table: %w", err)
	}
	if legacyArchived {
		return errors.New("legacy recovery-key archive already exists without a migration marker")
	}
	err = s.WriteUsers(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id,user_id,key_hash,used,used_at,created_at FROM recovery_keys`)
		if err != nil {
			return fmt.Errorf("read legacy recovery keys: %w", err)
		}
		type legacyRecoveryKey struct {
			id, userID, keyHash, usedAt, createdAt sql.NullString
			used                                   sql.NullBool
		}
		keys := make([]legacyRecoveryKey, 0)
		for rows.Next() {
			var key legacyRecoveryKey
			if err := rows.Scan(&key.id, &key.userID, &key.keyHash, &key.used, &key.usedAt, &key.createdAt); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scan legacy recovery key: %w", err)
			}
			keys = append(keys, key)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return fmt.Errorf("iterate legacy recovery keys: %w", err)
		}
		for _, key := range keys {
			userID := strings.TrimSpace(key.userID.String)
			if userID == "" {
				return fmt.Errorf("legacy recovery key %q has an empty account ID", key.id.String)
			}
			var accountExists int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE id=?`, userID).Scan(&accountExists); err != nil {
				return fmt.Errorf("check owner of legacy recovery key %q: %w", key.id.String, err)
			}
			if accountExists != 1 {
				return fmt.Errorf("legacy recovery key %q references a missing account", key.id.String)
			}
			digest, err := hex.DecodeString(strings.TrimSpace(key.keyHash.String))
			if err != nil || len(digest) != sha256.Size {
				continue
			}
			createdAt, err := parseLegacyMFATimestamp(key.createdAt.String)
			if err != nil {
				return fmt.Errorf("legacy recovery key %q has an invalid creation time: %w", key.id.String, err)
			}
			usedAt, err := parseLegacyMFATimestamp(key.usedAt.String)
			if err != nil {
				return fmt.Errorf("legacy recovery key %q has an invalid used time: %w", key.id.String, err)
			}
			if key.used.Bool && usedAt == 0 {
				usedAt = createdAt
				if usedAt == 0 {
					usedAt = time.Now().UTC().Unix()
				}
			}
			setID := uuid.NewSHA1(uuid.NameSpaceOID, []byte("caslink:legacy-recovery:user:"+userID)).String()
			if _, err := tx.ExecContext(ctx, `INSERT INTO mfa_recovery_keys_new(user_type,user_id,set_id,key_hash,state,used_at,created_at) VALUES('user',?,?,?,'active',?,?)`, userID, setID, strings.ToLower(key.keyHash.String), nullableUnix(usedAt), createdAt); err != nil {
				return fmt.Errorf("copy legacy recovery key %q: %w", key.id.String, err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(id,applied_at) VALUES(?,?)`, marker, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			return fmt.Errorf("mark recovery-key migration: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return s.finalizeRecoveryKeysSwap(ctx, legacyArchived)
}

func nullableUnix(value int64) any {
	if value == 0 {
		return nil
	}
	return value
}

func (s *Store) migrateLegacyTOTPRecoveryKeys(ctx context.Context) error {
	const marker = "mfa:totp_backup_codes:v1"
	applied, err := s.migrationApplied(ctx, marker)
	if err != nil || applied {
		return err
	}
	hasBackupCodes, err := s.schemaColumnExists(ctx, s.usersWriteDB, "totp_secrets", "backup_codes")
	if err != nil || !hasBackupCodes {
		return err
	}
	tx, err := s.usersWriteDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin legacy TOTP recovery-key migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, `SELECT user_type,user_id,backup_codes FROM totp_secrets WHERE backup_codes IS NOT NULL AND backup_codes<>'' AND backup_codes<>'[]'`)
	if err != nil {
		return fmt.Errorf("read legacy TOTP recovery keys: %w", err)
	}
	type legacyRecoverySet struct {
		userType string
		userID   any
		encoded  string
	}
	sets := make([]legacyRecoverySet, 0)
	for rows.Next() {
		var set legacyRecoverySet
		if err := rows.Scan(&set.userType, &set.userID, &set.encoded); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan legacy TOTP recovery keys: %w", err)
		}
		sets = append(sets, set)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("iterate legacy TOTP recovery keys: %w", err)
	}
	for _, set := range sets {
		if set.userType != "admin" && set.userType != "user" {
			slog.Error("legacy TOTP recovery set has an unknown account type; preserving it", "source_table", "totp_secrets", "user_type", set.userType)
			continue
		}
		var hashes []string
		if err := json.Unmarshal([]byte(set.encoded), &hashes); err != nil {
			continue
		}
		validHashes := make([]string, 0, len(hashes))
		for _, hash := range hashes {
			decoded, err := hex.DecodeString(strings.TrimSpace(hash))
			if err == nil && len(decoded) == sha256.Size {
				validHashes = append(validHashes, strings.ToLower(strings.TrimSpace(hash)))
			}
		}
		if len(validHashes) == 0 {
			continue
		}
		var existing int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_keys WHERE user_type=? AND user_id=?`, set.userType, set.userID).Scan(&existing); err != nil {
			return fmt.Errorf("check existing %s recovery-key set: %w", set.userType, err)
		}
		if existing != 0 {
			continue
		}
		setID := uuid.NewSHA1(uuid.NameSpaceOID, []byte(fmt.Sprintf("caslink:legacy-totp-recovery:%s:%v", set.userType, set.userID))).String()
		for _, hash := range validHashes {
			if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_keys(user_type,user_id,set_id,key_hash,state,used_at) VALUES(?,?,?,?,'active',NULL)`, set.userType, set.userID, setID, hash); err != nil {
				return fmt.Errorf("copy %s TOTP recovery key: %w", set.userType, err)
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(id,applied_at) VALUES(?,?)`, marker, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		return fmt.Errorf("mark legacy TOTP recovery-key migration: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit legacy TOTP recovery-key migration: %w", err)
	}
	return nil
}

func parseLegacyMFATimestamp(value string) (int64, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, nil
	}
	if timestamp, err := strconv.ParseInt(value, 10, 64); err == nil {
		return timestamp, nil
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC().Unix(), nil
		}
	}
	return 0, fmt.Errorf("unsupported timestamp")
}

func (s *Store) finalizeRecoveryKeysSwap(ctx context.Context, legacyArchived bool) error {
	return s.WriteUsers(ctx, func(tx *sql.Tx) error {
		if s.driver == "mysql" || s.driver == "mariadb" {
			from := "mfa_recovery_keys_new"
			if legacyArchived {
				_, err := tx.ExecContext(ctx, `RENAME TABLE `+s.usersTableName(from)+` TO `+s.usersTableName("recovery_keys"))
				if err != nil {
					return fmt.Errorf("activate canonical recovery-key table: %w", err)
				}
				return nil
			}
			_, err := tx.ExecContext(ctx, `RENAME TABLE `+s.usersTableName("recovery_keys")+` TO `+s.usersTableName("legacy_mfa_recovery_keys")+`, `+s.usersTableName(from)+` TO `+s.usersTableName("recovery_keys"))
			if err != nil {
				return fmt.Errorf("atomically swap canonical recovery-key table: %w", err)
			}
			return nil
		}
		if !legacyArchived {
			if err := s.renameUsersTable(ctx, tx, "recovery_keys", "legacy_mfa_recovery_keys"); err != nil {
				return fmt.Errorf("archive legacy recovery-key table: %w", err)
			}
		}
		if err := s.renameUsersTable(ctx, tx, "mfa_recovery_keys_new", "recovery_keys"); err != nil {
			return fmt.Errorf("activate canonical recovery-key table: %w", err)
		}
		return nil
	})
}

func (s *Store) MigrateLegacyPasskeys(rpID string) error {
	rpID = strings.TrimSpace(strings.Trim(rpID, "."))
	if rpID == "" || net.ParseIP(strings.Trim(rpID, "[]")) != nil || strings.ContainsAny(rpID, "/?#@ \t\n") {
		slog.Warn("legacy passkey migration is deferred until a valid relying-party ID is available")
		return nil
	}
	if err := s.migrateReducedPasskeysTable(context.Background(), rpID); err != nil {
		return err
	}
	for _, source := range []struct{ table, userType string }{
		{"passkey_credentials", "user"},
		{"admin_passkey_credentials", "admin"},
	} {
		if err := s.migrateLegacyPasskeySource(context.Background(), source.table, source.userType, rpID); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) migrateReducedPasskeysTable(ctx context.Context, rpID string) error {
	canonicalColumns := []struct{ name, ddl string }{
		{"credential_id", "TEXT"}, {"rp_id", "TEXT"}, {"credential_json", "TEXT"},
		{"state", "TEXT NOT NULL DEFAULT 'active'"}, {"pending_expires_at", "INTEGER"},
		{"aaguid", "TEXT"}, {"last_used", "INTEGER"}, {"transports", "TEXT"},
	}
	missing := make([]struct{ name, ddl string }, 0, len(canonicalColumns))
	for _, column := range canonicalColumns {
		exists, err := s.schemaColumnExists(ctx, s.usersWriteDB, "passkeys", column.name)
		if err != nil {
			return fmt.Errorf("inspect passkeys.%s: %w", column.name, err)
		}
		if !exists {
			missing = append(missing, column)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	for _, column := range []string{"id", "user_type", "user_id", "name", "public_key", "sign_count", "created_at"} {
		exists, err := s.schemaColumnExists(ctx, s.usersWriteDB, "passkeys", column)
		if err != nil {
			return err
		}
		if !exists {
			slog.Error("reduced passkeys table has an unknown schema; preserving it without migration", "source_table", "passkeys", "missing_column", column)
			return fmt.Errorf("reduced passkeys table is missing required column %s", column)
		}
	}
	err := s.WriteUsers(ctx, func(tx *sql.Tx) error {
		for _, column := range missing {
			if _, err := tx.ExecContext(ctx, `ALTER TABLE passkeys ADD COLUMN `+column.name+` `+column.ddl); err != nil {
				return fmt.Errorf("add passkeys.%s: %w", column.name, err)
			}
		}
		rows, err := tx.QueryContext(ctx, `SELECT id,user_type,user_id,name,public_key,sign_count,aaguid,created_at,last_used,credential_id,rp_id FROM passkeys`)
		if err != nil {
			return fmt.Errorf("read reduced passkeys: %w", err)
		}
		type credential struct {
			id, userType, name, publicKey, aaguid sql.NullString
			userID, signCount                     sql.NullString
			createdAt, lastUsed                   sql.NullString
			credentialID, relyingParty            sql.NullString
		}
		legacy := make([]credential, 0)
		for rows.Next() {
			var row credential
			if err := rows.Scan(&row.id, &row.userType, &row.userID, &row.name, &row.publicKey, &row.signCount, &row.aaguid, &row.createdAt, &row.lastUsed, &row.credentialID, &row.relyingParty); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scan reduced passkey: %w", err)
			}
			legacy = append(legacy, row)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return fmt.Errorf("iterate reduced passkeys: %w", err)
		}
		for _, row := range legacy {
			var serialized struct {
				ID        string `json:"id"`
				PublicKey string `json:"publicKey"`
			}
			credentialJSON := row.publicKey.String
			parseErr := json.Unmarshal([]byte(credentialJSON), &serialized)
			credentialID, state, publicKey := row.credentialID.String, "active", row.publicKey.String
			if credentialID == "" && parseErr == nil {
				credentialID = serialized.ID
			}
			if credentialID == "" || parseErr != nil || serialized.ID == "" {
				credentialID, state = row.id.String, "unreadable"
			}
			if parseErr == nil && serialized.PublicKey != "" {
				publicKey = serialized.PublicKey
			}
			relyingParty := row.relyingParty.String
			if relyingParty == "" {
				relyingParty = rpID
			}
			createdAt, err := parseLegacyMFATimestamp(row.createdAt.String)
			if err != nil {
				return fmt.Errorf("reduced passkey %q has invalid creation time: %w", row.id.String, err)
			}
			lastUsed, err := parseLegacyMFATimestamp(row.lastUsed.String)
			if err != nil {
				return fmt.Errorf("reduced passkey %q has invalid last-used time: %w", row.id.String, err)
			}
			var duplicate int
			if err := tx.QueryRowContext(ctx, `SELECT 1 FROM passkeys WHERE credential_id=? AND id<>?`, credentialID, row.id.String).Scan(&duplicate); err == nil {
				credentialID, state = uuid.NewString(), "unreadable"
			} else if !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("check duplicate reduced passkey %q: %w", row.id.String, err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE passkeys SET credential_id=?,rp_id=?,credential_json=?,state=?,pending_expires_at=NULL,public_key=?,created_at=?,last_used=? WHERE id=?`, credentialID, relyingParty, credentialJSON, state, publicKey, createdAt, nullableUnix(lastUsed), row.id.String); err != nil {
				return fmt.Errorf("migrate reduced passkey %q: %w", row.id.String, err)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := s.rebuildReducedPasskeysTable(ctx); err != nil {
		return err
	}
	if _, err := s.execSchemaStatement(ctx, s.usersWriteDB, `CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(user_type,user_id)`); err != nil {
		return fmt.Errorf("index migrated passkey owners: %w", err)
	}
	if _, err := s.execSchemaStatement(ctx, s.usersWriteDB, `CREATE UNIQUE INDEX IF NOT EXISTS idx_passkeys_credential_id ON passkeys(credential_id)`); err != nil {
		return fmt.Errorf("index migrated passkey credential IDs: %w", err)
	}
	return nil
}

func (s *Store) rebuildReducedPasskeysTable(ctx context.Context) error {
	userIDType, err := s.schemaColumnType(ctx, s.usersWriteDB, "passkeys", "user_id")
	if err != nil {
		return fmt.Errorf("inspect passkeys.user_id type: %w", err)
	}
	var dialectIDType string
	switch {
	case strings.Contains(strings.ToLower(userIDType), "char"), strings.Contains(strings.ToLower(userIDType), "text"), strings.Contains(strings.ToLower(userIDType), "clob"):
		dialectIDType = "TEXT"
	case strings.Contains(strings.ToLower(userIDType), "int"), strings.Contains(strings.ToLower(userIDType), "serial"):
		dialectIDType = "INTEGER"
	default:
		return fmt.Errorf("passkeys.user_id has unsupported stored key type %q", userIDType)
	}
	if s.driver != "sqlite" && s.driver != "sqlite2" && s.driver != "sqlite3" && s.driver != "libsql" && s.driver != "turso" && s.driver != "" {
		if dialectIDType == "TEXT" {
			dialectIDType = "VARCHAR(255)"
		} else {
			dialectIDType = "BIGINT"
		}
	}
	stage := s.usersTableName("passkeys_migration_new")
	old := s.usersTableName("passkeys")
	if err := s.takePremigrationSnapshot(ctx, s.usersWriteDB, UsersRole, old); err != nil {
		return fmt.Errorf("snapshot passkeys before schema rebuild: %w", err)
	}
	ddl := `CREATE TABLE ` + stage + ` (
		id VARCHAR(255) PRIMARY KEY,
		credential_id VARCHAR(512) NOT NULL UNIQUE,
		user_type VARCHAR(32) NOT NULL,
		user_id ` + dialectIDType + ` NOT NULL,
		name VARCHAR(255) NOT NULL,
		public_key TEXT NOT NULL,
		sign_count BIGINT NOT NULL DEFAULT 0,
		transports TEXT,
		aaguid VARCHAR(64),
		rp_id VARCHAR(253) NOT NULL,
		credential_json TEXT NOT NULL,
		state VARCHAR(32) NOT NULL DEFAULT 'active' CHECK (state IN ('pending_ack','active','unreadable')),
		pending_expires_at BIGINT,
		created_at BIGINT NOT NULL DEFAULT 0,
		last_used BIGINT
	)`
	if s.driver == "sqlite" || s.driver == "sqlite2" || s.driver == "sqlite3" || s.driver == "libsql" || s.driver == "turso" || s.driver == "" {
		ddl = `CREATE TABLE ` + stage + ` (
			id TEXT PRIMARY KEY,
			credential_id TEXT NOT NULL UNIQUE,
			user_type TEXT NOT NULL,
			user_id ` + dialectIDType + ` NOT NULL,
			name TEXT NOT NULL,
			public_key TEXT NOT NULL,
			sign_count INTEGER NOT NULL DEFAULT 0,
			transports TEXT,
			aaguid TEXT,
			rp_id TEXT NOT NULL,
			credential_json TEXT NOT NULL,
			state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('pending_ack','active','unreadable')),
			pending_expires_at INTEGER,
			created_at INTEGER NOT NULL DEFAULT 0,
			last_used INTEGER
		)`
	}
	tx, err := s.usersWriteDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin reduced passkeys table rebuild: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("create passkeys migration table: %w", err)
	}
	columns := `id,credential_id,user_type,user_id,name,public_key,sign_count,transports,aaguid,rp_id,credential_json,state,pending_expires_at,created_at,last_used`
	if _, err := tx.ExecContext(ctx, `INSERT INTO `+stage+` (`+columns+`) SELECT `+columns+` FROM `+old); err != nil {
		return fmt.Errorf("copy passkeys into constrained migration table: %w", err)
	}
	var oldCount, newCount int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+old).Scan(&oldCount); err != nil {
		return fmt.Errorf("count existing passkeys: %w", err)
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+stage).Scan(&newCount); err != nil {
		return fmt.Errorf("count migrated passkeys: %w", err)
	}
	if oldCount != newCount {
		return fmt.Errorf("passkeys rebuild copied %d of %d rows", newCount, oldCount)
	}
	switch s.driver {
	case "mysql", "mariadb":
		archive := s.usersTableName("passkeys_migration_old")
		if _, err := tx.ExecContext(ctx, `RENAME TABLE `+old+` TO `+archive+`, `+stage+` TO `+old); err != nil {
			return fmt.Errorf("swap constrained passkeys table: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DROP TABLE `+archive); err != nil {
			return fmt.Errorf("remove rebuilt passkeys source table: %w", err)
		}
	case "sqlserver", "mssql":
		if _, err := tx.ExecContext(ctx, `DROP TABLE `+old); err != nil {
			return fmt.Errorf("replace reduced passkeys table: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `EXEC sp_rename ?, ?`, stage, old); err != nil {
			return fmt.Errorf("activate constrained passkeys table: %w", err)
		}
	default:
		if _, err := tx.ExecContext(ctx, `DROP TABLE `+old); err != nil {
			return fmt.Errorf("replace reduced passkeys table: %w", err)
		}
		if err := s.renameUsersTable(ctx, tx, "passkeys_migration_new", "passkeys"); err != nil {
			return fmt.Errorf("activate constrained passkeys table: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit reduced passkeys table rebuild: %w", err)
	}
	for _, column := range []string{"credential_id", "rp_id", "credential_json"} {
		notNull, err := s.schemaColumnNotNull(ctx, s.usersWriteDB, "passkeys", column)
		if err != nil {
			return fmt.Errorf("inspect passkeys.%s constraint: %w", column, err)
		}
		if !notNull {
			return fmt.Errorf("passkeys.%s remains nullable after migration backfill", column)
		}
	}
	return nil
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

func (s *Store) migrateLegacyPasskeySource(ctx context.Context, sourceTable, userType, fallbackRPID string) error {
	marker := "mfa:passkeys:" + sourceTable + ":v1"
	applied, err := s.migrationApplied(ctx, marker)
	if err != nil {
		return err
	}
	if applied {
		return nil
	}
	exists, err := s.schemaColumnExists(ctx, s.usersWriteDB, sourceTable, "id")
	if err != nil || !exists {
		return err
	}
	shared, err := s.schemaColumnExists(ctx, s.usersWriteDB, sourceTable, "user_type")
	if err != nil || shared {
		return err
	}
	for _, column := range []string{"user_id", "credential_id", "public_key", "sign_count", "name", "aaguid", "created_at"} {
		present, err := s.schemaColumnExists(ctx, s.usersWriteDB, sourceTable, column)
		if err != nil {
			return err
		}
		if !present {
			slog.Error("legacy passkey table has an unknown schema; preserving it without migration", "source_table", sourceTable, "missing_column", column)
			return fmt.Errorf("legacy passkey table %s is missing required column %s", sourceTable, column)
		}
	}
	transportsPresent, err := s.schemaColumnExists(ctx, s.usersWriteDB, sourceTable, "transports")
	if err != nil {
		return err
	}
	activePresent, err := s.schemaColumnExists(ctx, s.usersWriteDB, sourceTable, "active")
	if err != nil {
		return err
	}
	rpIDPresent, err := s.schemaColumnExists(ctx, s.usersWriteDB, sourceTable, "rp_id")
	if err != nil {
		return err
	}
	transportExpr, activeExpr := `NULL`, `1`
	rpIDExpr := `NULL`
	if transportsPresent {
		transportExpr = `transports`
	}
	if activePresent {
		activeExpr = `active`
	}
	if rpIDPresent {
		rpIDExpr = `rp_id`
	}
	return s.WriteUsers(ctx, func(tx *sql.Tx) error {
		query := `SELECT id,user_id,credential_id,public_key,sign_count,name,aaguid,` + transportExpr + `,created_at,last_used,` + activeExpr + `,` + rpIDExpr + ` FROM ` + sourceTable
		rows, err := tx.QueryContext(ctx, query)
		if err != nil {
			return fmt.Errorf("read legacy %s credentials: %w", sourceTable, err)
		}
		type legacyCredential struct {
			id, userID, credentialID, name, aaguid, transports, createdAt, lastUsed, rpID sql.NullString
			publicKey                                                                     []byte
			signCount, active                                                             sql.NullInt64
		}
		credentials := make([]legacyCredential, 0)
		for rows.Next() {
			var credential legacyCredential
			if err := rows.Scan(&credential.id, &credential.userID, &credential.credentialID, &credential.publicKey, &credential.signCount, &credential.name, &credential.aaguid, &credential.transports, &credential.createdAt, &credential.lastUsed, &credential.active, &credential.rpID); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scan legacy %s credential: %w", sourceTable, err)
			}
			credentials = append(credentials, credential)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return fmt.Errorf("iterate legacy %s credentials: %w", sourceTable, err)
		}
		for _, credential := range credentials {
			userID := strings.TrimSpace(credential.userID.String)
			if userID == "" {
				return fmt.Errorf("legacy %s credential %q has an empty account ID", sourceTable, credential.id.String)
			}
			accountTable := "users"
			if userType == "admin" {
				accountTable = "admins"
			}
			var accountExists int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+accountTable+` WHERE id=?`, userID).Scan(&accountExists); err != nil {
				return fmt.Errorf("check owner of legacy %s credential %q: %w", sourceTable, credential.id.String, err)
			}
			if accountExists != 1 {
				return fmt.Errorf("legacy %s credential %q references a missing account", sourceTable, credential.id.String)
			}
			credentialID := credential.credentialID.String
			if credentialID == "" {
				return fmt.Errorf("legacy %s credential %q has no credential ID", sourceTable, credential.id.String)
			}
			var existingUserType string
			var existingUserID sql.NullString
			err := tx.QueryRowContext(ctx, `SELECT user_type,user_id FROM passkeys WHERE credential_id=?`, credentialID).Scan(&existingUserType, &existingUserID)
			if err == nil {
				if existingUserType == userType && existingUserID.String == userID {
					continue
				}
				return fmt.Errorf("legacy %s credential %q conflicts with a canonical credential owner", sourceTable, credential.id.String)
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("check legacy %s credential %q: %w", sourceTable, credential.id.String, err)
			}
			credentialJSON := string(credential.publicKey)
			var serialized struct {
				ID        string `json:"id"`
				PublicKey string `json:"publicKey"`
			}
			parseErr := json.Unmarshal(credential.publicKey, &serialized)
			state := "active"
			publicKey := base64.StdEncoding.EncodeToString(credential.publicKey)
			if parseErr == nil && serialized.PublicKey != "" {
				publicKey = serialized.PublicKey
			} else {
				state = "unreadable"
			}
			if credential.active.Valid && credential.active.Int64 == 0 {
				state = "unreadable"
			}
			createdAt, err := parseLegacyMFATimestamp(credential.createdAt.String)
			if err != nil {
				return fmt.Errorf("legacy %s credential %q has invalid creation time: %w", sourceTable, credential.id.String, err)
			}
			lastUsed, err := parseLegacyMFATimestamp(credential.lastUsed.String)
			if err != nil {
				return fmt.Errorf("legacy %s credential %q has invalid last-used time: %w", sourceTable, credential.id.String, err)
			}
			id := credential.id.String
			var duplicateID int
			if err := tx.QueryRowContext(ctx, `SELECT 1 FROM passkeys WHERE id=?`, id).Scan(&duplicateID); err == nil {
				id = uuid.NewString()
			} else if !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("check legacy %s passkey ID %q: %w", sourceTable, id, err)
			}
			rpID := fallbackRPID
			if credential.rpID.Valid && strings.TrimSpace(credential.rpID.String) != "" {
				rpID = strings.TrimSpace(credential.rpID.String)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO passkeys(id,credential_id,user_type,user_id,name,public_key,sign_count,transports,aaguid,rp_id,credential_json,state,pending_expires_at,created_at,last_used) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,NULL,?,?)`, id, credentialID, userType, userID, credential.name.String, publicKey, credential.signCount.Int64, nullableLegacyText(credential.transports.String), nullableLegacyText(credential.aaguid.String), rpID, credentialJSON, state, createdAt, nullableUnix(lastUsed)); err != nil {
				return fmt.Errorf("copy legacy %s credential %q: %w", sourceTable, credential.id.String, err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(id,applied_at) VALUES(?,?)`, marker, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			return fmt.Errorf("mark legacy %s passkey migration: %w", sourceTable, err)
		}
		return nil
	})
}

func (s *Store) schemaColumnNotNull(ctx context.Context, db *sql.DB, table, column string) (bool, error) {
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
	actualTable := prefix + table
	switch s.driver {
	case "sqlite", "sqlite2", "sqlite3", "libsql", "turso", "":
		rows, err := db.QueryContext(ctx, `PRAGMA table_info("`+strings.ReplaceAll(actualTable, `"`, `""`)+`")`)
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
				return notnull != 0, nil
			}
		}
		return false, rows.Err()
	case "postgres", "postgresql":
		var notNull bool
		err := db.QueryRowContext(ctx, `SELECT is_nullable='NO' FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=? AND column_name=?`, actualTable, column).Scan(&notNull)
		return notNull, err
	case "mysql", "mariadb":
		var notNull bool
		err := db.QueryRowContext(ctx, `SELECT is_nullable='NO' FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name=? AND column_name=?`, actualTable, column).Scan(&notNull)
		return notNull, err
	case "sqlserver", "mssql":
		var notNull bool
		err := db.QueryRowContext(ctx, `SELECT is_nullable=0 FROM sys.columns WHERE object_id=OBJECT_ID(?) AND name=?`, actualTable, column).Scan(&notNull)
		return notNull, err
	default:
		return false, fmt.Errorf("unsupported database driver %q", s.driver)
	}
}

func (s *Store) migrateLegacyTOTPColumns(table, userType string) error {
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()
	columns := func(names ...string) ([]string, error) {
		found := make([]string, 0, len(names))
		for _, name := range names {
			exists, err := s.schemaColumnExists(ctx, s.usersWriteDB, table, name)
			if err != nil {
				return nil, fmt.Errorf("inspect %s.%s: %w", table, name, err)
			}
			if exists {
				found = append(found, name)
			}
		}
		return found, nil
	}
	secrets, err := columns("totp_secret", "two_factor_secret", "two_fa_secret")
	if err != nil {
		return err
	}
	enabled, err := columns("totp_enabled", "two_factor_enabled", "two_fa_enabled")
	if err != nil {
		return err
	}
	if len(secrets) == 0 && len(enabled) == 0 {
		return nil
	}
	if len(secrets) > 1 || len(enabled) > 1 {
		slog.Error("legacy TOTP columns have conflicting aliases; table was not changed", "source_table", table)
		return errors.New("legacy TOTP columns have conflicting aliases")
	}
	secretColumn, enabledColumn := "", ""
	if len(secrets) == 1 {
		secretColumn = secrets[0]
	}
	if len(enabled) == 1 {
		enabledColumn = enabled[0]
	}
	if secretColumn == "" || enabledColumn == "" {
		slog.Error("legacy TOTP table is missing its secret or enabled column; table was not changed", "source_table", table)
		return errors.New("legacy TOTP table is missing required secret or enabled column")
	}
	secretNullable, err := s.schemaColumnNotNull(ctx, s.usersWriteDB, table, secretColumn)
	if err != nil {
		return fmt.Errorf("inspect %s.%s nullability: %w", table, secretColumn, err)
	}
	secretReset := secretColumn + "=NULL"
	if secretNullable {
		secretReset = secretColumn + "=''"
	}
	tx, err := s.usersWriteDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin %s TOTP migration: %w", table, err)
	}
	defer func() { _ = tx.Rollback() }()
	enabledPredicate := enabledColumn + `<>0`
	if s.driver == "postgres" || s.driver == "postgresql" {
		enabledPredicate = enabledColumn + ` IS TRUE`
	}
	rows, err := tx.QueryContext(ctx, `SELECT id,`+secretColumn+`,`+enabledColumn+` FROM `+table+` WHERE `+secretColumn+` IS NOT NULL OR `+enabledPredicate)
	if err != nil {
		return fmt.Errorf("read legacy %s TOTP records: %w", table, err)
	}
	type legacyTOTP struct {
		id      any
		secret  sql.NullString
		enabled sql.NullBool
	}
	legacy := make([]legacyTOTP, 0)
	for rows.Next() {
		var row legacyTOTP
		if err := rows.Scan(&row.id, &row.secret, &row.enabled); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan legacy %s TOTP record: %w", table, err)
		}
		if row.secret.Valid && row.secret.String != "" && row.enabled.Valid && row.enabled.Bool {
			legacy = append(legacy, row)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("iterate legacy %s TOTP records: %w", table, err)
	}
	key := s.encryptionKeySnapshot()
	for _, row := range legacy {
		secret := row.secret.String
		if !strings.HasPrefix(secret, "enc:v1:") {
			if len(key) != appcrypto.KeySize {
				return fmt.Errorf("legacy %s TOTP secret for account %v is plaintext and the encryption key is unavailable", table, row.id)
			}
			ciphertext, err := appcrypto.EncryptGCM(key, []byte(secret))
			if err != nil {
				return fmt.Errorf("encrypt legacy %s TOTP secret for account %v: %w", table, row.id, err)
			}
			secret = "enc:v1:" + ciphertext
		}
		var existing int
		err := tx.QueryRowContext(ctx, `SELECT 1 FROM totp_secrets WHERE user_type=? AND user_id=?`, userType, row.id).Scan(&existing)
		if err == nil {
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("check canonical %s TOTP record %v: %w", table, row.id, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO totp_secrets(user_type,user_id,secret,state,pending_expires_at,created_at) VALUES(?,?,?,'active',NULL,?)`, userType, row.id, secret, time.Now().UTC().Unix()); err != nil {
			return fmt.Errorf("copy legacy %s TOTP record %v: %w", table, row.id, err)
		}
	}
	enabledReset := enabledColumn + `=0`
	if s.driver == "postgres" || s.driver == "postgresql" {
		enabledReset = enabledColumn + `=FALSE`
	}
	if _, err := tx.ExecContext(ctx, `UPDATE `+table+` SET `+secretReset+`,`+enabledReset); err != nil {
		return fmt.Errorf("clear legacy %s TOTP columns: %w", table, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit %s TOTP migration: %w", table, err)
	}
	return nil
}
