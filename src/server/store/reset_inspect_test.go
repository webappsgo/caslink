package store

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/config"
)

func TestInspectResetDatabaseReadsSQLiteWithoutCreatingFiles(t *testing.T) {
	dataDir := t.TempDir()
	state, err := InspectResetDatabase(context.Background(), config.DatabaseConfig{Driver: "sqlite"}, dataDir)
	if err != nil {
		t.Fatalf("inspect missing database: %v", err)
	}
	if state.Exists || state.HasApplicationTables || state.SpecVersion != "" {
		t.Fatalf("missing database inspection = %+v", state)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "db", "server.db")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("inspection created server.db: stat error = %v", err)
	}
}

func TestResetTableOrderCoversApplicationRegistry(t *testing.T) {
	ordered := make(map[string]struct{}, len(resetApplicationTableOrder))
	for _, table := range resetApplicationTableOrder {
		if _, duplicate := ordered[table]; duplicate {
			t.Errorf("reset table %q appears more than once", table)
		}
		ordered[table] = struct{}{}
		if _, registered := resetApplicationTables[table]; !registered {
			t.Errorf("reset table %q is missing from the application registry", table)
		}
	}
	for table := range resetApplicationTables {
		if _, listed := ordered[table]; !listed {
			t.Errorf("application table %q is missing from reset order", table)
		}
	}
}

func TestInspectResetDatabaseFindsSQLiteSpecVersion(t *testing.T) {
	dataDir := t.TempDir()
	databasePath := filepath.Join(dataDir, "db", "server.db")
	if err := os.MkdirAll(filepath.Dir(databasePath), 0700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE server_state (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO server_state(key,value,updated_at) VALUES('server.spec_version','202612310700','now')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	state, err := InspectResetDatabase(context.Background(), config.DatabaseConfig{Driver: "sqlite"}, dataDir)
	if err != nil {
		t.Fatalf("inspect existing database: %v", err)
	}
	if !state.Exists || !state.HasApplicationTables || state.SpecVersion != "202612310700" {
		t.Fatalf("existing database inspection = %+v", state)
	}
}

func TestResetApplicationDatabasesDoesNotPartiallyDropWhenTargetIsUnreachable(t *testing.T) {
	dataDir := t.TempDir()
	databasePath := filepath.Join(dataDir, "db", "server.db")
	if err := os.MkdirAll(filepath.Dir(databasePath), 0700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE server_state (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE admins (id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO server_state(key,value,updated_at) VALUES('server.spec_version','202612310700','now')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("reserve an unreachable database endpoint: %v", err)
	}
	address := listener.Addr().(*net.TCPAddr)
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	err = ResetApplicationDatabases(ctx, []config.DatabaseConfig{
		{Driver: "sqlite", URL: databasePath},
		{Driver: "postgres", Host: "127.0.0.1", Port: address.Port, Name: "caslink", Username: "caslink"},
	}, config.CacheConfig{}, "", dataDir)
	if err == nil {
		t.Fatal("reset unexpectedly succeeded with an unreachable configured target")
	}

	check, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := check.Close(); err != nil {
			t.Errorf("close reset verification database: %v", err)
		}
	}()
	var tableName string
	if err := check.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name='admins'`).Scan(&tableName); err != nil {
		t.Fatalf("unreachable target caused a partial reset; admins table is unavailable: %v", err)
	}
}

func TestResetApplicationDatabasesDropsCurrentMemberWhenAnotherMemberIsStale(t *testing.T) {
	dataDir := t.TempDir()
	paths := []string{
		filepath.Join(dataDir, "stale.db"),
		filepath.Join(dataDir, "current.db"),
	}
	versions := []string{"202612310700", config.ResetCutoffVersion()}
	for index, databasePath := range paths {
		db, err := sql.Open("sqlite", databasePath)
		if err != nil {
			t.Fatalf("open member %d: %v", index, err)
		}
		if _, err := db.Exec(`CREATE TABLE server_state (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
			t.Fatalf("create state table for member %d: %v", index, err)
		}
		if _, err := db.Exec(`CREATE TABLE admins (id INTEGER PRIMARY KEY)`); err != nil {
			t.Fatalf("create admins table for member %d: %v", index, err)
		}
		if _, err := db.Exec(`INSERT INTO server_state(key,value,updated_at) VALUES('server.spec_version',?,'now')`, versions[index]); err != nil {
			t.Fatalf("write spec version for member %d: %v", index, err)
		}
		if err := db.Close(); err != nil {
			t.Fatalf("close member %d: %v", index, err)
		}
	}

	if err := ResetApplicationDatabases(context.Background(), []config.DatabaseConfig{
		{Driver: "sqlite", URL: paths[0]},
		{Driver: "sqlite", URL: paths[1]},
	}, config.CacheConfig{}, "", dataDir); err != nil {
		t.Fatalf("reset mixed-version members: %v", err)
	}
	for index, databasePath := range paths {
		db, err := sql.Open("sqlite", databasePath)
		if err != nil {
			t.Fatalf("reopen member %d: %v", index, err)
		}
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='admins'`).Scan(&count); err != nil {
			if closeErr := db.Close(); closeErr != nil {
				t.Errorf("close member %d after verification error: %v", index, closeErr)
			}
			t.Fatalf("check member %d after reset: %v", index, err)
		}
		if err := db.Close(); err != nil {
			t.Fatalf("close checked member %d: %v", index, err)
		}
		if count != 0 {
			t.Errorf("admins table remains on member %d after another member triggered reset", index)
		}
	}
}

func TestResetDatabaseDropOrderPreservesStaleMarkerForRetry(t *testing.T) {
	stores := []*Store{{}, {}}
	states := []ResetDatabaseState{
		{HasApplicationTables: true, SpecVersion: "202612310700"},
		{HasApplicationTables: true, SpecVersion: config.ResetCutoffVersion()},
	}
	statePresent := []bool{true, true}
	failCurrentMarker := true
	lastDrop := ""
	dropTable := func(_ context.Context, st *Store, table string) error {
		index := 0
		member := "0"
		if st == stores[1] {
			index = 1
			member = "1"
		}
		lastDrop = table + ":" + member
		if failCurrentMarker && index == 1 && table == "server_state" {
			return errors.New("injected member failure")
		}
		if table == "server_state" {
			statePresent[index] = false
		}
		return nil
	}
	if err := dropResetApplicationTablesAcrossDatabases(context.Background(), stores, states, dropTable); err == nil {
		t.Fatal("injected member failure was ignored")
	}
	if !statePresent[0] {
		t.Fatal("stale member marker was removed before all members completed")
	}

	failCurrentMarker = false
	if err := dropResetApplicationTablesAcrossDatabases(context.Background(), stores, states, dropTable); err != nil {
		t.Fatalf("retry reset after partial drop: %v", err)
	}
	if statePresent[0] || statePresent[1] {
		t.Fatalf("state markers remain after successful retry: %v", statePresent)
	}
	if lastDrop != "server_state:0" {
		t.Fatalf("last reset table drop = %q, want stale member server_state last", lastDrop)
	}
}
