package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSavePreservesExternalServerConfigSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic link creation requires platform-specific privileges on Windows")
	}
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	targetDir := filepath.Join(root, "external")
	if err := os.Mkdir(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(targetDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(targetDir, "server.yml")
	if err := os.WriteFile(target, []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(configDir, "server.yml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	cfg := DefaultConfig()
	cfg.Server.Port = 8181
	if err := Save(configDir, cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}
	info, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("Save replaced the server.yml symlink")
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "port: 8181") {
		t.Fatalf("resolved target does not contain updated port: %s", data)
	}
}

func TestWritePrivateYAMLPreservesExternalSecretsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic link creation requires platform-specific privileges on Windows")
	}
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.Mkdir(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "external-secrets.yml")
	if err := os.WriteFile(target, []byte("server:\n  token: old\n"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(configDir, "secrets.yml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateYAML(link, map[string]any{"server": map[string]any{"token": "new"}}); err != nil {
		t.Fatalf("writePrivateYAML: %v", err)
	}
	info, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("writePrivateYAML replaced the secrets.yml symlink")
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "token: new") {
		t.Fatalf("resolved secret target does not contain updated token: %s", data)
	}
}

func TestLoadResolvesAndCreatesAppDirectoryTargets(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic link creation requires platform-specific privileges on Windows")
	}
	root := t.TempDir()
	configTarget := filepath.Join(root, "external-config")
	if err := os.Mkdir(configTarget, 0700); err != nil {
		t.Fatal(err)
	}
	configLink := filepath.Join(root, "config")
	if err := os.Symlink(configTarget, configLink); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(root, "data")
	cacheDir := filepath.Join(root, "cache")
	cacheTempTarget := filepath.Join(root, "external-cache-tmp")
	if err := os.Mkdir(cacheDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(cacheTempTarget, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(cacheTempTarget, filepath.Join(cacheDir, "tmp")); err != nil {
		t.Fatal(err)
	}
	logDir := filepath.Join(root, "log")
	backupDir := filepath.Join(root, "backup")
	pidPath := filepath.Join(root, "run", "caslink.pid")
	cfg, err := Load([]string{"--config", configLink, "--data", dataDir, "--cache", cacheDir, "--log", logDir, "--backup", backupDir, "--pid", pidPath})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Paths.Config != configTarget {
		t.Fatalf("config path = %q, want resolved target %q", cfg.Paths.Config, configTarget)
	}
	if cfg.Paths.CacheTemp != cacheTempTarget {
		t.Fatalf("cache temporary path = %q, want resolved target %q", cfg.Paths.CacheTemp, cacheTempTarget)
	}
	for _, path := range []string{dataDir, cacheDir, logDir, filepath.Join(dataDir, "db")} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("directory %s was not created: %v", path, err)
		}
		if !info.IsDir() {
			t.Errorf("path %s mode = %s, want directory", path, info.Mode())
		}
	}
	info, err := os.Lstat(configLink)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("Load replaced the config directory symlink")
	}
	info, err = os.Lstat(filepath.Join(cacheDir, "tmp"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("Load replaced the cache temporary directory symlink")
	}
}
