package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadUsesRecordedPrimaryBackupDirectoryForDefault(t *testing.T) {
	t.Setenv("BACKUP_DIR", "")
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	cacheDir := filepath.Join(root, "cache")
	logDir := filepath.Join(root, "log")
	primaryDir := filepath.Join(root, "primary-backups")
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "backup.state"), []byte(`{"primary":"`+primaryDir+`","directories":[]}`), 0600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load([]string{"--config", configDir, "--data", dataDir, "--cache", cacheDir, "--log", logDir})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Paths.BackupSource != "default" {
		t.Fatalf("backup source = %q, want default", cfg.Paths.BackupSource)
	}
	if cfg.Paths.Backup != primaryDir {
		t.Fatalf("backup path = %q, want recorded primary %q", cfg.Paths.Backup, primaryDir)
	}
}
