package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"github.com/webappsgo/caslink/src/config"
)

func TestProbeDatabaseConnectionSQLiteIsReadOnly(t *testing.T) {
	directory := t.TempDir()
	databasePath := filepath.Join(directory, "server.db")
	db, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Ping(); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.DatabaseConfig{Driver: "sqlite", URL: databasePath}
	if err := ProbeDatabaseConnection(context.Background(), cfg, directory); err != nil {
		t.Fatalf("probe existing SQLite database: %v", err)
	}
	after, err := os.Stat(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		t.Fatalf("read-only probe changed the SQLite file: before=%v after=%v", before, after)
	}
}

func TestProbeDatabaseConnectionDoesNotCreateSQLiteFile(t *testing.T) {
	directory := t.TempDir()
	databasePath := filepath.Join(directory, "missing.db")
	err := ProbeDatabaseConnection(context.Background(), config.DatabaseConfig{Driver: "sqlite", URL: databasePath}, directory)
	if err == nil {
		t.Fatal("probe of missing SQLite file succeeded")
	}
	if _, err := os.Stat(databasePath); !os.IsNotExist(err) {
		t.Fatalf("probe created a SQLite file: stat error=%v", err)
	}
}

func TestValidateDatabaseConfigRejectsDriverURLMismatch(t *testing.T) {
	err := ValidateDatabaseConfig(config.DatabaseConfig{Driver: "postgres", URL: "mysql://localhost/caslink"})
	if err == nil {
		t.Fatal("driver and URL mismatch was accepted")
	}
}
