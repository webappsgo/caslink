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

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/paths"
)

// ValidateDatabaseConfig parses the connection settings without opening a
// connection or changing persistent state.
func ValidateDatabaseConfig(cfg config.DatabaseConfig) error {
	driver, _, _, _, _, _, _, _, err := resolveRuntimeDatabase(cfg)
	if err != nil {
		return err
	}
	selected := normalizeProbeDriver(cfg.Driver)
	resolved := normalizeProbeDriver(driver)
	if selected != "" && selected != resolved {
		return errors.New("db.url driver does not match db.driver")
	}
	switch strings.ToLower(driver) {
	case "sqlite", "sqlite2", "sqlite3", "postgres", "postgresql", "mysql", "mariadb", "mssql", "sqlserver", "libsql", "turso":
		return nil
	default:
		return errors.New("db.driver must be sqlite, libsql, postgres, mysql, or mssql")
	}
}

func normalizeProbeDriver(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "sqlite", "sqlite2", "sqlite3", "file":
		return "sqlite"
	case "postgres", "pgsql", "postgresql":
		return "postgres"
	case "mysql", "mariadb":
		return "mysql"
	case "mssql", "sqlserver":
		return "mssql"
	case "libsql", "turso":
		return "libsql"
	default:
		return ""
	}
}

// ProbeDatabaseConnection opens and pings one submitted connection without
// initializing schemas, running migrations, or writing database data.
func ProbeDatabaseConnection(ctx context.Context, cfg config.DatabaseConfig, dataDir string) error {
	if err := ValidateDatabaseConfig(cfg); err != nil {
		return err
	}
	driver, host, port, name, username, password, sslMode, connectionURL, err := resolveRuntimeDatabase(cfg)
	if err != nil {
		return err
	}
	var db *sql.DB
	switch strings.ToLower(driver) {
	case "libsql", "turso":
		db, err = openLibSQLRole(connectionURL, cfg.Token, "", nil)
	case "sqlite", "sqlite2", "sqlite3":
		databasePath := name
		if connectionURL == "" {
			databasePath = name
			if !filepath.IsAbs(databasePath) {
				databasePath = filepath.Join(paths.GetDatabaseDir(dataDir), "server.db")
			}
		}
		if databasePath == "" || !filepath.IsAbs(databasePath) {
			return errors.New("SQLite database path must be absolute")
		}
		info, statErr := os.Stat(databasePath)
		if statErr != nil {
			return errors.New("SQLite database file is not available")
		}
		if !info.Mode().IsRegular() {
			return errors.New("SQLite database path is not a regular file")
		}
		readOnlyURL := (&url.URL{Scheme: "file", Path: filepath.ToSlash(databasePath)}).String() + "?mode=ro"
		db, err = sql.Open("sqlite", readOnlyURL)
	default:
		db, err = openDBRole(driver, host, port, name, username, password, sslMode, "", "")
	}
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("database connection failed")
	}
	return nil
}
