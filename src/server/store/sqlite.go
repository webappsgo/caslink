package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// openSQLite opens a SQLite database file
// Uses modernc.org/sqlite (pure Go, CGO_ENABLED=0 compatible)
func openSQLite(dbPath string, observers ...*dbMetricsObserver) (*sql.DB, error) {
	// Ensure database directory exists
	dbDir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dbDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create database directory: %w", err)
	}

	// Connection string with options
	// Driver name is "sqlite" for modernc.org/sqlite
	connStr := fmt.Sprintf("file:%s?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)&_txlock=immediate", dbPath)

	// Open database
	var observer *dbMetricsObserver
	if len(observers) > 0 {
		observer = observers[0]
	}
	db, err := openSQLDB("sqlite", connStr, observer)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	// SQLite uses a single file; limit concurrent writers to avoid "database is locked".
	// Readers are not limited (WAL mode supports concurrent reads).
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(5 * time.Minute)

	// Verify connection
	if err := db.Ping(); err != nil {
		return nil, errors.Join(fmt.Errorf("failed to ping database: %w", err), db.Close())
	}

	var mode string
	if err := db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil || !strings.EqualFold(mode, "wal") {
		closeErr := db.Close()
		if err != nil {
			slog.Error("SQLite WAL verification failed", "path", dbPath, "error", err)
			return nil, errors.Join(fmt.Errorf("SQLite WAL verification failed for %s: %w", dbPath, err), closeErr)
		}
		slog.Error("SQLite WAL unavailable", "path", dbPath, "journal_mode", mode)
		return nil, errors.Join(fmt.Errorf("SQLite WAL unavailable for %s: journal mode is %q", dbPath, mode), closeErr)
	}
	pragmas := []string{"PRAGMA cache_size = -64000", "PRAGMA temp_store = MEMORY"}

	for _, pragma := range pragmas {
		if _, err := db.Exec(pragma); err != nil {
			return nil, errors.Join(fmt.Errorf("failed to set pragma: %w", err), db.Close())
		}
	}

	return db, nil
}

func openSQLiteHandles(dbPath string, observer *dbMetricsObserver) (writeDB, readDB *sql.DB, err error) {
	dbDir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dbDir, 0755); err != nil {
		return nil, nil, fmt.Errorf("failed to create database directory: %w", err)
	}
	base := fmt.Sprintf("file:%s?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)", dbPath)
	writeDB, err = openSQLDB("sqlite", base+"&_txlock=immediate", observer)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to open SQLite writer: %w", err)
	}
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)
	writeDB.SetConnMaxLifetime(0)
	if err = writeDB.Ping(); err != nil {
		return nil, nil, errors.Join(fmt.Errorf("failed to ping SQLite writer: %w", err), writeDB.Close())
	}
	var mode string
	if err = writeDB.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil || !strings.EqualFold(mode, "wal") {
		closeErr := writeDB.Close()
		if err != nil {
			slog.Error("SQLite WAL verification failed", "path", dbPath, "error", err)
			return nil, nil, errors.Join(fmt.Errorf("SQLite WAL verification failed for %s: %w", dbPath, err), closeErr)
		}
		slog.Error("SQLite WAL unavailable", "path", dbPath, "journal_mode", mode)
		return nil, nil, errors.Join(fmt.Errorf("SQLite WAL unavailable for %s: journal mode is %q", dbPath, mode), closeErr)
	}
	readDB, err = openSQLDB("sqlite", base+"&_pragma=query_only(1)", observer)
	if err != nil {
		return nil, nil, errors.Join(fmt.Errorf("failed to open SQLite reader: %w", err), writeDB.Close())
	}
	readDB.SetMaxOpenConns(25)
	readDB.SetMaxIdleConns(10)
	readDB.SetConnMaxLifetime(0)
	if err = readDB.Ping(); err != nil {
		return nil, nil, errors.Join(fmt.Errorf("failed to ping SQLite reader: %w", err), readDB.Close(), writeDB.Close())
	}
	return writeDB, readDB, nil
}

// DBType returns the normalised database driver name (sqlite, postgres, mysql, sqlserver).
func (s *Store) DBType() string {
	if s.driver != "" {
		return s.driver
	}
	return "sqlite"
}

// DBLocality returns "local" for SQLite and "remote" for network databases.
func (s *Store) DBLocality() string {
	switch s.DBType() {
	case "postgres", "postgresql", "mysql", "mariadb", "sqlserver", "mssql":
		return "remote"
	default:
		return "local"
	}
}

// Ping checks if the database connection is alive
func (s *Store) Ping() error {
	if err := s.ServerDB.Ping(); err != nil {
		return fmt.Errorf("server.db ping failed: %w", err)
	}

	if err := s.UsersDB.Ping(); err != nil {
		return fmt.Errorf("users.db ping failed: %w", err)
	}

	return nil
}

// CheckDatabase probes every distinct read and write handle with a trivial
// query, so health checks detect a stale pool before application work uses it.
func (s *Store) CheckDatabase(ctx context.Context) error {
	if s == nil {
		return errors.New("database store is unavailable")
	}
	handles := []struct {
		name string
		db   *sql.DB
	}{
		{name: "server write", db: s.writer(ServerRole)},
		{name: "server read", db: s.reader(ServerRole)},
		{name: "users write", db: s.writer(UsersRole)},
		{name: "users read", db: s.reader(UsersRole)},
	}
	checked := make(map[*sql.DB]bool, len(handles))
	for _, handle := range handles {
		if handle.db == nil {
			return fmt.Errorf("%s database handle is unavailable", handle.name)
		}
		if checked[handle.db] {
			continue
		}
		checked[handle.db] = true
		probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		var result int
		err := handle.db.QueryRowContext(probeCtx, "SELECT 1").Scan(&result)
		cancel()
		if err != nil {
			return fmt.Errorf("%s database probe failed: %w", handle.name, err)
		}
		if result != 1 {
			return fmt.Errorf("%s database probe returned %d", handle.name, result)
		}
	}
	return nil
}

// CountURLs returns the total number of shortened URLs.
func (s *Store) CountURLs() (int64, error) {
	var n int64
	err := s.UsersDB.QueryRow(`SELECT COUNT(*) FROM urls`).Scan(&n)
	return n, err
}

// CountClicks24h returns the number of clicks recorded in the last 24 hours.
func (s *Store) CountClicks24h() (int64, error) {
	var n int64
	err := s.UsersDB.QueryRow(
		`SELECT COUNT(*) FROM clicks WHERE clicked_at >= datetime('now', '-1 day')`,
	).Scan(&n)
	return n, err
}

// Stats returns database statistics
func (s *Store) Stats() (map[string]interface{}, error) {
	stats := make(map[string]interface{})

	// Server DB stats
	var urlCount, clickCount int
	if err := s.UsersDB.QueryRow("SELECT COUNT(*) FROM urls").Scan(&urlCount); err != nil {
		urlCount = 0
	}
	if err := s.UsersDB.QueryRow("SELECT COUNT(*) FROM clicks").Scan(&clickCount); err != nil {
		clickCount = 0
	}

	// Users DB stats
	var userCount, adminCount int
	if err := s.UsersDB.QueryRow("SELECT COUNT(*) FROM users").Scan(&userCount); err != nil {
		userCount = 0
	}
	if err := s.UsersDB.QueryRow("SELECT COUNT(*) FROM admins").Scan(&adminCount); err != nil {
		adminCount = 0
	}

	stats["urls"] = urlCount
	stats["clicks"] = clickCount
	stats["users"] = userCount
	stats["admins"] = adminCount
	stats["server_db_open_conns"] = s.ServerDB.Stats().OpenConnections
	stats["users_db_open_conns"] = s.UsersDB.Stats().OpenConnections

	return stats, nil
}
