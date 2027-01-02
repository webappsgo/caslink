//go:build databasecompat

package database_compatibility

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "github.com/microsoft/go-mssqldb"
	"github.com/tursodatabase/libsql-client-go/libsql"
	_ "modernc.org/sqlite"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/store"
)

type databaseTarget struct {
	name      string
	driver    string
	dsn       string
	dateType  string
	dateQuery string
	libSQL    bool
}

type databaseConnection interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func TestDatabaseTimestampCompatibility(t *testing.T) {
	targets := []databaseTarget{
		{name: "sqlite", driver: "sqlite", dateType: "timestamp", dateQuery: `PRAGMA table_info(%s)`},
		{name: "postgres", driver: "pgx", dsn: "postgres://postgres@postgres:5432/postgres?sslmode=disable", dateType: "timestamp with time zone"},
		{name: "mysql", driver: "mysql", dsn: "root@tcp(mysql:3306)/mysql", dateType: "datetime"},
		{name: "mariadb", driver: "mysql", dsn: "root@tcp(mariadb:3306)/mysql", dateType: "datetime"},
		{name: "mssql", driver: "sqlserver", dateType: "datetime2"},
		{name: "libsql", dsn: "http://libsql:8080", dateType: "timestamp", dateQuery: `PRAGMA table_info(%s)`, libSQL: true},
	}
	selected, err := selectDatabaseTargets(targets, strings.TrimSpace(os.Getenv("CASLINK_DATABASE_COMPAT_TARGET")))
	if err != nil {
		t.Fatal(err)
	}
	compatibilityHost := strings.TrimSpace(os.Getenv("CASLINK_DATABASE_COMPAT_HOST"))
	if compatibilityHost != "" && net.ParseIP(compatibilityHost) == nil {
		t.Fatalf("CASLINK_DATABASE_COMPAT_HOST must be an IP address, got %q", compatibilityHost)
	}
	for _, target := range selected {
		target := target
		if compatibilityHost != "" {
			switch target.name {
			case "postgres":
				target.dsn = fmt.Sprintf("postgres://postgres@%s:5432/postgres?sslmode=disable", compatibilityHost)
			case "mysql", "mariadb":
				target.dsn = fmt.Sprintf("root@tcp(%s:3306)/mysql", compatibilityHost)
			case "libsql":
				target.dsn = fmt.Sprintf("http://%s:8080", compatibilityHost)
			}
		}
		t.Run(target.name, func(t *testing.T) {
			if target.name == "mssql" {
				password := strings.TrimSpace(os.Getenv("CASLINK_DATABASE_COMPAT_MSSQL_PASSWORD"))
				if password == "" {
					t.Fatal("CASLINK_DATABASE_COMPAT_MSSQL_PASSWORD is required for the disposable local MSSQL container")
				}
				connectionURL := &url.URL{Scheme: "sqlserver", User: url.UserPassword("sa", password), Host: net.JoinHostPort(databaseCompatibilityHost(target.name), "1433"), RawQuery: "database=master&encrypt=disable"}
				target.dsn = connectionURL.String()
			}
			projectStore := openProjectStore(t, target)
			projectTable := "tokens"
			if target.name != "sqlite" {
				projectTable = "usr_tokens"
			}
			mappedType := columnType(t, context.Background(), projectStore.UsersDB, target, projectTable, "expires_at")
			if mappedType != target.dateType {
				t.Fatalf("project schema %s.expires_at SQL type = %q, want mapping-table type %q", projectTable, mappedType, target.dateType)
			}
			testStartupSchemaIdempotence(t, projectStore)
			verifyTextTimestampSchema(t, projectStore, target)
			target.dateType = mappedType
			testTarget(t, target)
		})
	}
}

func testStartupSchemaIdempotence(t *testing.T, projectStore *store.Store) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if _, err := projectStore.UsersDB.ExecContext(ctx, `INSERT INTO users(username,email,password_hash) VALUES(?,?,?)`, "schema-compat-user", "schema-compat@example.test", "existing-hash"); err != nil {
		t.Fatalf("seed user before repeated startup schema: %v", err)
	}
	if err := projectStore.InitSchema(); err != nil {
		t.Fatalf("repeat startup schema initialization: %v", err)
	}
	var status string
	if err := projectStore.UsersDB.QueryRowContext(ctx, `SELECT account_status FROM users WHERE username=?`, "schema-compat-user").Scan(&status); err != nil {
		t.Fatalf("read user after repeated startup schema: %v", err)
	}
	if status != "active" {
		t.Fatalf("user account_status after repeated startup schema = %q, want active", status)
	}
}

func selectDatabaseTargets(targets []databaseTarget, name string) ([]databaseTarget, error) {
	if name == "" {
		return targets, nil
	}
	for _, target := range targets {
		if target.name == name {
			return []databaseTarget{target}, nil
		}
	}
	return nil, fmt.Errorf("unsupported database compatibility target %q", name)
}

func databaseCompatibilityHost(targetName string) string {
	if host := strings.TrimSpace(os.Getenv("CASLINK_DATABASE_COMPAT_HOST")); host != "" {
		return host
	}
	return targetName
}

func TestSelectDatabaseTargets(t *testing.T) {
	targets := []databaseTarget{{name: "sqlite"}, {name: "postgres"}}
	if got, err := selectDatabaseTargets(targets, ""); err != nil || len(got) != len(targets) {
		t.Fatalf("select all targets = %v, %v; want %d targets", got, err, len(targets))
	}
	if got, err := selectDatabaseTargets(targets, "postgres"); err != nil || len(got) != 1 || got[0].name != "postgres" {
		t.Fatalf("select postgres target = %v, %v; want postgres only", got, err)
	}
	if got, err := selectDatabaseTargets(targets, "unknown"); err == nil || got != nil {
		t.Fatalf("select unknown target = %v, %v; want an error and no targets", got, err)
	}
}

func verifyTextTimestampSchema(t *testing.T, projectStore *store.Store, target databaseTarget) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	table := "app_secrets"
	revocationTable := "app_secret_revocations"
	if target.name != "sqlite" {
		table = "srv_app_secrets"
		revocationTable = "srv_app_secret_revocations"
	}
	dataType := columnType(t, ctx, projectStore.ServerDB, target, table, "updated_at")
	if !isTextTimestampType(target.name, dataType) {
		t.Fatalf("project schema %s.updated_at SQL type = %q; RFC 3339 text timestamps must remain textual", table, dataType)
	}
	revocationType := columnType(t, ctx, projectStore.ServerDB, target, revocationTable, "revoked_at")
	if !isTextTimestampType(target.name, revocationType) {
		t.Fatalf("project schema %s.revoked_at SQL type = %q; RFC 3339 text timestamps must remain textual", revocationTable, revocationType)
	}
	if err := projectStore.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatalf("initialize disposable app secrets for %s text timestamp check: %v", target.name, err)
	}

	cases := []string{
		"2038-01-19T03:14:07Z",
		"2038-01-19T03:14:08Z",
		"2040-01-01T00:00:00Z",
		"9999-12-31T23:59:59Z",
	}
	for index, stamp := range cases {
		value, err := time.Parse(time.RFC3339, stamp)
		if err != nil {
			t.Fatalf("parse RFC 3339 test timestamp %q: %v", stamp, err)
		}
		if _, err := projectStore.ServerDB.ExecContext(ctx, `DELETE FROM app_secrets WHERE name IN ('cookie_signing_key_previous','cookie_signing_key_previous_until')`); err != nil {
			t.Fatalf("clear disposable prior cookie keys for %s timestamp check: %v", target.name, err)
		}
		if _, err := projectStore.ServerDB.ExecContext(ctx, `UPDATE app_secrets SET updated_at=? WHERE name='cookie_signing_key'`, stamp); err != nil {
			t.Fatalf("write %s RFC 3339 text timestamp %s: %v", target.name, stamp, err)
		}
		var stored string
		if err := projectStore.ServerDB.QueryRowContext(ctx, `SELECT updated_at FROM app_secrets WHERE name='cookie_signing_key'`).Scan(&stored); err != nil {
			t.Fatalf("read %s RFC 3339 text timestamp %s: %v", target.name, stamp, err)
		}
		if stored != stamp {
			t.Fatalf("%s text timestamp round trip = %q, want %q", target.name, stored, stamp)
		}
		rotated, err := projectStore.RotateCookieSigningKeyIfDue(ctx, value.Add(500*time.Millisecond), time.Second, time.Hour)
		if err != nil {
			t.Fatalf("application timestamp parser rejected %s RFC 3339 value %s: %v", target.name, stamp, err)
		}
		if rotated {
			t.Fatalf("application timestamp parser changed %s value %s before its one-second age", target.name, stamp)
		}
		rotated, err = projectStore.RotateCookieSigningKeyIfDue(ctx, value.Add(2*time.Second), time.Second, time.Hour)
		if err != nil {
			t.Fatalf("application timestamp parser rejected %s RFC 3339 value %s: %v", target.name, stamp, err)
		}
		if !rotated {
			t.Fatalf("application timestamp parser did not classify %s value %s as due", target.name, stamp)
		}
		version := index + 1
		nodeID := fmt.Sprintf("database-compat-%d", version)
		if _, err := projectStore.ServerDB.ExecContext(ctx, `INSERT INTO app_secret_revocations(name,version,node_id,revoked_at) VALUES(?,?,?,?)`, "database-compat", version, nodeID, stamp); err != nil {
			t.Fatalf("write %s revoked_at text timestamp %s: %v", target.name, stamp, err)
		}
		var storedRevocation string
		if err := projectStore.ServerDB.QueryRowContext(ctx, `SELECT revoked_at FROM app_secret_revocations WHERE name=? AND version=? AND node_id=?`, "database-compat", version, nodeID).Scan(&storedRevocation); err != nil {
			t.Fatalf("read %s revoked_at text timestamp %s: %v", target.name, stamp, err)
		}
		if storedRevocation != stamp {
			t.Fatalf("%s revoked_at text timestamp round trip = %q, want %q", target.name, storedRevocation, stamp)
		}
		parsed, err := store.ParseAppSecretTimestamp(storedRevocation)
		if err != nil || parsed.UTC().Format(time.RFC3339) != stamp {
			t.Fatalf("%s revoked_at RFC 3339 parse = %s, %v; want %s", target.name, parsed.UTC().Format(time.RFC3339), err, stamp)
		}
	}
}

func isTextTimestampType(driver, dataType string) bool {
	switch driver {
	case "sqlite", "libsql", "postgres", "mysql", "mariadb":
		return dataType == "text"
	case "mssql":
		return dataType == "nvarchar"
	default:
		return false
	}
}

func openProjectStore(t *testing.T, target databaseTarget) *store.Store {
	t.Helper()

	dataDir := t.TempDir()
	var projectStore *store.Store
	var err error
	switch target.name {
	case "sqlite":
		projectStore, err = store.OpenStoreWithConfig("sqlite", "", 0, filepath.Join(dataDir, "server.db"), "", "", "", dataDir)
	case "postgres":
		projectStore, err = store.OpenStoreWithConfig("postgres", databaseCompatibilityHost(target.name), 5432, "postgres", "postgres", "", "disable", dataDir)
	case "mysql":
		projectStore, err = store.OpenStoreWithConfig("mysql", databaseCompatibilityHost(target.name), 3306, "mysql", "root", "", "", dataDir)
	case "mariadb":
		projectStore, err = store.OpenStoreWithConfig("mariadb", databaseCompatibilityHost(target.name), 3306, "mysql", "root", "", "", dataDir)
	case "mssql":
		projectStore, err = store.OpenStoreWithConfig("sqlserver", databaseCompatibilityHost(target.name), 1433, "master", "sa", os.Getenv("CASLINK_DATABASE_COMPAT_MSSQL_PASSWORD"), "disable", dataDir)
	case "libsql":
		projectStore, err = store.OpenStoreWithRuntimeConfig(config.DatabaseConfig{Driver: "libsql", URL: target.dsn}, config.CacheConfig{}, "", dataDir)
	default:
		t.Fatalf("unsupported project schema target %q", target.name)
	}
	if err != nil {
		t.Fatalf("initialize project schema for %s: %v", target.name, err)
	}
	t.Cleanup(func() {
		if err := projectStore.Close(); err != nil {
			t.Errorf("close %s project schema store: %v", target.name, err)
		}
	})
	return projectStore
}

func testTarget(t *testing.T, target databaseTarget) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	var db *sql.DB
	var err error
	if target.libSQL {
		connector, connectorErr := libsql.NewConnector(target.dsn)
		if connectorErr != nil {
			t.Fatalf("configure libSQL connector: %v", connectorErr)
		}
		db = sql.OpenDB(connector)
	} else if target.name == "sqlite" {
		db, err = sql.Open(target.driver, "file:"+t.TempDir()+"/timestamp-compat.sqlite")
	} else if target.name == "mysql" || target.name == "mariadb" {
		var config *mysqldriver.Config
		config, err = mysqldriver.ParseDSN(target.dsn)
		if err == nil {
			config.ParseTime = true
			db, err = sql.Open(target.driver, config.FormatDSN())
		}
	} else {
		db, err = sql.Open(target.driver, target.dsn)
	}
	if err != nil {
		t.Fatalf("open %s database: %v", target.name, err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)

	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatalf("connect to %s database: %v", target.name, err)
	}
	defer func() { _ = conn.Close() }()

	table := uniqueTableName(t)
	dateSQLType := target.dateType
	if _, err := conn.ExecContext(ctx, `CREATE TABLE `+table+` (epoch_seconds BIGINT NOT NULL, wall_time `+dateSQLType+` NOT NULL)`); err != nil {
		t.Fatalf("create %s compatibility table: %v", target.name, err)
	}
	defer func() {
		if _, err := conn.ExecContext(context.Background(), `DROP TABLE `+table); err != nil {
			t.Errorf("drop %s compatibility table: %v", target.name, err)
		}
	}()

	if got := columnType(t, ctx, conn, target, table, "wall_time"); got != target.dateType {
		t.Fatalf("%s wall_time SQL type = %q, want %q", target.name, got, target.dateType)
	}
	if target.name == "mysql" || target.name == "mariadb" {
		if got := columnType(t, ctx, conn, target, table, "wall_time"); got == "timestamp" {
			t.Fatalf("%s wall_time must use DATETIME, not TIMESTAMP", target.name)
		}
	}

	cases := []struct {
		seconds int64
		stamp   string
	}{
		{2147483647, "2038-01-19T03:14:07Z"},
		{2147483648, "2038-01-19T03:14:08Z"},
		{2208988800, "2040-01-01T00:00:00Z"},
		{253402300799, "9999-12-31T23:59:59Z"},
	}
	for _, test := range cases {
		value, err := time.Parse(time.RFC3339, test.stamp)
		if err != nil {
			t.Fatalf("parse test timestamp %q: %v", test.stamp, err)
		}
		if _, err := conn.ExecContext(ctx, insertSQL(target, table), test.seconds, value.UTC()); err != nil {
			t.Fatalf("%s bind epoch %d and timestamp %s: %v", target.name, test.seconds, test.stamp, err)
		}
	}

	rows, err := conn.QueryContext(ctx, `SELECT epoch_seconds,wall_time FROM `+table+` ORDER BY epoch_seconds`)
	if err != nil {
		t.Fatalf("%s read compatibility values: %v", target.name, err)
	}
	defer func() { _ = rows.Close() }()
	for _, test := range cases {
		if !rows.Next() {
			t.Fatalf("%s returned fewer than %d timestamp rows: %v", target.name, len(cases), rows.Err())
		}
		var seconds int64
		var value time.Time
		if err := rows.Scan(&seconds, &value); err != nil {
			t.Fatalf("%s scan epoch %d: %v", target.name, test.seconds, err)
		}
		if seconds != test.seconds || value.UTC().Format(time.RFC3339) != test.stamp {
			t.Fatalf("%s round trip = (%d, %s), want (%d, %s)", target.name, seconds, value.UTC().Format(time.RFC3339), test.seconds, test.stamp)
		}
	}
	if rows.Next() {
		t.Fatalf("%s returned extra timestamp rows", target.name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("%s iterate compatibility values: %v", target.name, err)
	}
}

func uniqueTableName(t *testing.T) string {
	t.Helper()
	var raw [4]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatalf("generate compatibility table suffix: %v", err)
	}
	return "caslink_timestamp_compat_" + hex.EncodeToString(raw[:])
}

func insertSQL(target databaseTarget, table string) string {
	switch target.name {
	case "postgres":
		return `INSERT INTO ` + table + `(epoch_seconds,wall_time) VALUES($1,$2)`
	case "mssql":
		return `INSERT INTO ` + table + `(epoch_seconds,wall_time) VALUES(@p1,@p2)`
	default:
		return `INSERT INTO ` + table + `(epoch_seconds,wall_time) VALUES(?,?)`
	}
}

func columnType(t *testing.T, ctx context.Context, conn databaseConnection, target databaseTarget, table, column string) string {
	t.Helper()
	switch target.name {
	case "sqlite", "libsql":
		rows, err := conn.QueryContext(ctx, fmt.Sprintf(target.dateQuery, table))
		if err != nil {
			t.Fatalf("read %s schema: %v", target.name, err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var cid, notNull, primaryKey int
			var name string
			var dataType sql.NullString
			var defaultValue any
			if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
				t.Fatalf("scan %s schema: %v", target.name, err)
			}
			if name == column {
				return strings.ToLower(dataType.String)
			}
		}
		t.Fatalf("%s.%s column is missing", table, column)
		return ""
	case "postgres":
		var dataType string
		if err := conn.QueryRowContext(ctx, `SELECT data_type FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=$1 AND column_name=$2`, table, column).Scan(&dataType); err != nil {
			t.Fatalf("read postgres schema: %v", err)
		}
		return strings.ToLower(dataType)
	case "mysql", "mariadb":
		var dataType string
		if err := conn.QueryRowContext(ctx, `SELECT DATA_TYPE FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name=? AND column_name=?`, table, column).Scan(&dataType); err != nil {
			t.Fatalf("read %s schema: %v", target.name, err)
		}
		return strings.ToLower(dataType)
	case "mssql":
		var dataType string
		if err := conn.QueryRowContext(ctx, `SELECT DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME=@p1 AND COLUMN_NAME=@p2`, table, column).Scan(&dataType); err != nil {
			t.Fatalf("read mssql schema: %v", err)
		}
		return strings.ToLower(dataType)
	default:
		t.Fatalf("unsupported compatibility target %q", target.name)
		return ""
	}
}
