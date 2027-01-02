package app

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrepareBackupDirectoriesReportsBothUnavailableWithoutStartupError(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	if err := os.Mkdir(dataDir, 0700); err != nil {
		t.Fatal(err)
	}
	primaryDir := filepath.Join(root, "primary")
	if err := os.WriteFile(primaryDir, []byte("wrong type"), 0600); err != nil {
		t.Fatal(err)
	}
	fallbackDir := filepath.Join(dataDir, "backup")
	if err := os.WriteFile(fallbackDir, []byte("wrong type"), 0600); err != nil {
		t.Fatal(err)
	}

	gotFallback, primaryErr, fallbackErr := prepareBackupDirectories(primaryDir, dataDir)
	if gotFallback != fallbackDir {
		t.Fatalf("fallback path = %q, want %q", gotFallback, fallbackDir)
	}
	if primaryErr == nil || fallbackErr == nil {
		t.Fatalf("probe errors = primary %v, fallback %v; want both unavailable", primaryErr, fallbackErr)
	}
}
