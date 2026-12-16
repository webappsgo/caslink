package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestDropInSymlinkReadsExternalTargetWithoutChangingIt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires platform-specific privileges on Windows")
	}
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	baseConfig := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(baseConfig, []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "external-settings.yml")
	if err := os.WriteFile(target, []byte("server:\n  port: 8081\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dropInDir, "20-external.yml")); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadServerConfigFromDir(configDir)
	if err != nil {
		t.Fatalf("load config with external symlinked drop-in: %v", err)
	}
	if cfg.Server.Port != 8081 {
		t.Fatalf("server.port = %d, want external drop-in value 8081", cfg.Server.Port)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("external drop-in target mode = %04o, want unchanged 0600", got)
	}
}

func TestDropInSymlinkIgnoresGroupWritableTarget(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires platform-specific privileges on Windows")
	}
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "external-settings.yml")
	if err := os.WriteFile(target, []byte("server:\n  port: 8081\n"), 0660); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0660); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dropInDir, "20-external.yml")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadServerConfigFromDir(configDir); err == nil {
		t.Fatal("expected insecure symlinked private drop-in to be rejected")
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0660 {
		t.Fatalf("insecure symlink target mode = %04o, want unchanged 0660", got)
	}
}

func TestDropInSymlinkRejectsWritesToExternalTarget(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires platform-specific privileges on Windows")
	}
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "external-settings.yml")
	content := []byte("server:\n  port: 8081\n")
	if err := os.WriteFile(target, content, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dropInDir, "20-external.yml")); err != nil {
		t.Fatal(err)
	}
	if err := SetServerValue(configDir, []string{"server", "port"}, 8082); err == nil {
		t.Fatal("SetConfigValue wrote through a symlinked drop-in")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(content) {
		t.Fatalf("external target changed after refused write: %q", got)
	}
}
