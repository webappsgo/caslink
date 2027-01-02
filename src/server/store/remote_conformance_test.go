package store

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/webappsgo/caslink/src/config"
)

func TestRemoteDatabaseRowEventConformance(t *testing.T) {
	remoteDSNs := map[string]string{
		"postgres":  os.Getenv("CASLINK_DB_CONFORMANCE_POSTGRES"),
		"mysql":     os.Getenv("CASLINK_DB_CONFORMANCE_MYSQL"),
		"sqlserver": os.Getenv("CASLINK_DB_CONFORMANCE_SQLSERVER"),
	}
	for _, driver := range []string{"postgres", "mysql", "sqlserver"} {
		dsn := remoteDSNs[driver]
		if dsn == "" {
			t.Skipf("set CASLINK_DB_CONFORMANCE_POSTGRES, CASLINK_DB_CONFORMANCE_MYSQL, and CASLINK_DB_CONFORMANCE_SQLSERVER to run the live cross-engine conformance test")
		}
	}
	dataRoot := os.Getenv("CASLINK_DB_CONFORMANCE_DATA_DIR")
	if dataRoot == "" {
		t.Fatal("CASLINK_DB_CONFORMANCE_DATA_DIR must point to project-scoped temporary storage")
	}
	dsns := map[string]string{
		"postgres":  remoteDSNs["postgres"],
		"mysql":     remoteDSNs["mysql"],
		"sqlserver": remoteDSNs["sqlserver"],
		"sqlite":    filepath.Join(dataRoot, "sqlite.db"),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	stores := make(map[string]*Store, len(dsns))
	for driver, dsn := range dsns {
		dataDir := filepath.Join(dataRoot, driver)
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			t.Fatalf("create %s test data directory: %v", driver, err)
		}
		st, err := OpenStoreWithRuntimeConfig(config.DatabaseConfig{URL: dsn}, config.CacheConfig{}, "", dataDir)
		if err != nil {
			t.Fatalf("open %s database and initialize schema: %v", driver, err)
		}
		stores[driver] = st
		t.Cleanup(func() { _ = st.Close() })
	}

	primary := stores["postgres"]
	primary.cacheType = "valkey"
	primary.Cache = redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	if !primary.ClusterEnabled() {
		t.Fatal("remote PostgreSQL primary did not enable cluster row-event capture")
	}

	const table = "conformance_rows"
	schemas := map[string]string{
		"sqlite": `CREATE TABLE IF NOT EXISTS conformance_rows (
			id TEXT NOT NULL PRIMARY KEY, identity_id INTEGER NOT NULL, integer_value INTEGER NOT NULL,
			decimal_text TEXT NOT NULL, enabled BOOLEAN NOT NULL, title TEXT NOT NULL,
			happened_at TEXT NOT NULL, payload BLOB, optional_text TEXT)`,
		"postgres": `CREATE TABLE IF NOT EXISTS conformance_rows (
			id TEXT NOT NULL PRIMARY KEY, identity_id BIGINT NOT NULL, integer_value BIGINT NOT NULL,
			decimal_text TEXT NOT NULL, enabled BOOLEAN NOT NULL, title TEXT NOT NULL,
			happened_at TIMESTAMP NOT NULL, payload BYTEA, optional_text TEXT)`,
		"mysql": `CREATE TABLE IF NOT EXISTS conformance_rows (
			id VARCHAR(64) NOT NULL PRIMARY KEY, identity_id BIGINT NOT NULL, integer_value BIGINT NOT NULL,
			decimal_text TEXT NOT NULL, enabled BOOLEAN NOT NULL, title TEXT NOT NULL,
			happened_at DATETIME(6) NOT NULL, payload LONGBLOB, optional_text TEXT)`,
		"sqlserver": `CREATE TABLE IF NOT EXISTS conformance_rows (
			id NVARCHAR(64) NOT NULL PRIMARY KEY, identity_id BIGINT IDENTITY(1,1) NOT NULL, integer_value BIGINT NOT NULL,
			decimal_text NVARCHAR(MAX) NOT NULL, enabled BIT NOT NULL, title NVARCHAR(MAX) NOT NULL,
			happened_at DATETIME2(7) NOT NULL, payload VARBINARY(MAX), optional_text NVARCHAR(MAX))`,
	}
	for driver, st := range stores {
		if _, err := st.UsersDB.ExecContext(ctx, schemas[driver]); err != nil {
			t.Fatalf("create conformance table on %s: %v", driver, err)
		}
	}

	rowID := uuid.NewString()
	const identityID int64 = 37
	occurredAt := time.Date(2040, time.January, 2, 3, 4, 5, 123456000, time.UTC)
	payload := []byte{0, 1, 2, 127, 128, 255}
	row := map[string]any{
		"id":            rowID,
		"identity_id":   identityID,
		"integer_value": int64(9007199254740993),
		"decimal_text":  "1234567890.00100",
		"enabled":       true,
		"title":         "Cross-engine replication — 日本語",
		"happened_at":   occurredAt,
		"payload":       payload,
		"optional_text": nil,
	}
	primaryTx, err := primary.writer(UsersRole).BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin primary row transaction: %v", err)
	}
	defer func() { _ = primaryTx.Rollback() }()
	if _, err := primaryTx.ExecContext(ctx, `INSERT INTO `+table+` (id,identity_id,integer_value,decimal_text,enabled,title,happened_at,payload,optional_text) VALUES (?,?,?,?,?,?,?,?,?)`, rowID, identityID, row["integer_value"], row["decimal_text"], row["enabled"], row["title"], occurredAt, payload, nil); err != nil {
		t.Fatalf("insert primary conformance row: %v", err)
	}
	if _, err := primary.AppendRowEventBatch(ctx, primaryTx, "conformance-v1", []RowEvent{{
		Table: table,
		Op:    "upsert",
		PK:    map[string]any{"id": rowID},
		Row:   row,
	}}); err != nil {
		t.Fatalf("append primary row event: %v", err)
	}
	if err := primaryTx.Commit(); err != nil {
		t.Fatalf("commit primary row and outbox event: %v", err)
	}

	var sequence int64
	if err := primary.ServerDB.QueryRowContext(ctx, `SELECT MAX(seq) FROM outbox`).Scan(&sequence); err != nil {
		t.Fatalf("read primary outbox sequence: %v", err)
	}
	events, err := primary.RowEventBatch(ctx, sequence)
	if err != nil || len(events) != 1 {
		t.Fatalf("read recorded primary event batch = %d events, error=%v", len(events), err)
	}
	for driver, replica := range stores {
		if driver == "postgres" {
			continue
		}
		if err := replica.ApplyRowEventBatch(ctx, UsersRole, events); err != nil {
			t.Fatalf("replay recorded event into %s: %v", driver, err)
		}
	}

	for driver, st := range stores {
		var gotID, decimalText, title string
		var integerValue int64
		var enabled bool
		var happenedAtValue any
		var gotPayload []byte
		var optionalText sql.NullString
		var gotIdentityID int64
		err := st.UsersDB.QueryRowContext(ctx, `SELECT id,identity_id,integer_value,decimal_text,enabled,title,happened_at,payload,optional_text FROM `+table+` WHERE id=?`, rowID).Scan(&gotID, &gotIdentityID, &integerValue, &decimalText, &enabled, &title, &happenedAtValue, &gotPayload, &optionalText)
		if err != nil {
			t.Fatalf("read conformance row from %s: %v", driver, err)
		}
		happenedAt, err := conformanceTimestamp(happenedAtValue)
		if err != nil {
			t.Fatalf("normalize %s happened_at value %T: %v", driver, happenedAtValue, err)
		}
		if gotID != rowID || gotIdentityID != identityID || integerValue != row["integer_value"].(int64) || decimalText != row["decimal_text"].(string) || !enabled || title != row["title"].(string) || !happenedAt.Equal(occurredAt) || !bytes.Equal(gotPayload, payload) || optionalText.Valid {
			t.Errorf("%s conformance row differs from primary: id=%q identity_id=%d integer=%d decimal=%q enabled=%t title=%q time=%s payload=%v optional=%+v", driver, gotID, gotIdentityID, integerValue, decimalText, enabled, title, happenedAt.Format(time.RFC3339Nano), gotPayload, optionalText)
		}
	}
}

func conformanceTimestamp(value any) (time.Time, error) {
	switch timestamp := value.(type) {
	case time.Time:
		return timestamp.UTC(), nil
	case string:
		return time.Parse(time.RFC3339Nano, timestamp)
	case []byte:
		return time.Parse(time.RFC3339Nano, string(timestamp))
	default:
		return time.Time{}, fmt.Errorf("unsupported timestamp value %T", value)
	}
}
