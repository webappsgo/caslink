package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResetConnectionFilesKeepOnlyConnectionSettings(t *testing.T) {
	directory := t.TempDir()
	if err := os.MkdirAll(filepath.Join(directory, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "server.yml"), []byte("server:\n  port: 9000\ndb:\n  driver: postgres\n  host: db.example\n  password: ${DB_PASSWORD}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "server.d", "10-db.yml"), []byte("db:\n  cluster:\n    1:\n      mysql:\n        host: replica.example\n        user: app\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "secrets.yml"), []byte("db:\n  token: stored-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteResetConnectionFiles(directory, directory); err != nil {
		t.Fatalf("write reset connection files: %v", err)
	}
	serverData, err := os.ReadFile(filepath.Join(directory, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	serverText := string(serverData)
	if !strings.Contains(serverText, "spec_version: 0") || !strings.Contains(serverText, "replica.example") || strings.Contains(serverText, "port: 9000") || strings.Contains(serverText, "password:") || strings.Contains(serverText, "token:") {
		t.Fatalf("reset server.yml contains unexpected settings: %s", serverText)
	}
	version, filesExist, resetRequired, err := InspectConfigSpecVersion(directory)
	if err != nil {
		t.Fatalf("inspect interrupted reset marker: %v", err)
	}
	if version != "0" || !filesExist || !resetRequired {
		t.Fatalf("interrupted reset marker = version %q, files exist %t, reset required %t", version, filesExist, resetRequired)
	}
	secretData, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	secretText := string(secretData)
	if !strings.Contains(secretText, "${DB_PASSWORD}") || !strings.Contains(secretText, "stored-token") {
		t.Fatalf("reset secrets.yml lost connection references: %s", secretText)
	}
	if err := WriteCompletedResetSpecVersion(directory); err != nil {
		t.Fatalf("write completed reset version: %v", err)
	}
	if _, err = os.ReadFile(filepath.Join(directory, "server.yml")); err != nil {
		t.Fatal(err)
	}
	version, filesExist, resetRequired, err = InspectConfigSpecVersion(directory)
	if err != nil {
		t.Fatalf("inspect completed reset: %v", err)
	}
	if version != RecordedSpecVersion() || !filesExist || resetRequired {
		t.Fatalf("completed reset = version %q, files exist %t, reset required %t; want %q, true, false", version, filesExist, resetRequired, RecordedSpecVersion())
	}
}
