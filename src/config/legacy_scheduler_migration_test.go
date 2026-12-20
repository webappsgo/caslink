package config

import (
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestLegacySchedulerScheduleMigratesInPlaceWithBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	original := []byte("server:\n  schedule:\n    backup_daily: '@every 2h'\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacySchedulerConfig([]string{path}); err != nil {
		t.Fatalf("migrate legacy scheduler schedule: %v", err)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil || string(backup) != string(original) {
		t.Fatalf("legacy backup = %q, err=%v; want exact original %q", backup, err, original)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		t.Fatalf("decode migrated configuration: %v", err)
	}
	if _, exists := configPathValue(root, "server.schedule"); exists {
		t.Fatal("legacy scheduler key remains in the active configuration")
	}
	if schedule, exists := configPathValue(root, "scheduler.backup_daily.schedule"); !exists || schedule != "@every 2h" {
		t.Fatalf("migrated schedule = %v, exists=%t", schedule, exists)
	}
}

func TestLegacySchedulerCanonicalScheduleWins(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	data := []byte("scheduler:\n  backup_daily:\n    schedule: '@every 3h'\nserver:\n  schedule:\n    backup_daily: '@every 2h'\n")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacySchedulerConfig([]string{path}); err != nil {
		t.Fatalf("migrate legacy scheduler schedule: %v", err)
	}
	merged, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("load migrated scheduler config: %v", err)
	}
	if got := merged.Server.Scheduler.Tasks["backup_daily"].Schedule; got != "@every 3h" {
		t.Fatalf("canonical schedule = %q, want @every 3h", got)
	}
}

func TestLegacySSLSectionMigratesInPlaceAndCanonicalValuesWin(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	original := []byte("ssl:\n  enabled: false\n  letsencrypt:\n    email: canonical@example.test\nserver:\n  ssl:\n    enabled: true\n    cert: /etc/caslink/cert.pem\n    letsencrypt:\n      email: legacy@example.test\n      challenge: dns-01\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacySSLSection([]string{path}); err != nil {
		t.Fatalf("migrate legacy SSL settings: %v", err)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil || string(backup) != string(original) {
		t.Fatalf("legacy backup = %q, err=%v; want original %q", backup, err, original)
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("load migrated SSL settings: %v", err)
	}
	if cfg.Server.SSL.Enabled || cfg.Server.SSL.Cert != "/etc/caslink/cert.pem" || cfg.Server.SSL.LetsEncrypt.Email != "canonical@example.test" || cfg.Server.SSL.LetsEncrypt.Challenge != "dns-01" {
		t.Fatalf("migrated SSL config = %+v", cfg.Server.SSL)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	if _, exists := configPathValue(root, "server.ssl"); exists {
		t.Fatalf("nested server.ssl remains after migration: %s", data)
	}
}

func TestLegacySchedulerSymlinkUsesReadOnlyFallback(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(filepath.Join(configDir, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(configDir, "server.d", "10-legacy.yml")
	target := filepath.Join(root, "readonly.yml")
	if err := os.WriteFile(target, []byte("server:\n  schedule:\n    backup_daily: '@every 4h'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("create symlink fixture: %v", err)
	}
	if err := migrateLegacySchedulerConfig([]string{path}); err == nil {
		t.Fatal("migration unexpectedly wrote through a symlink")
	}
	defaults, err := defaultConfigMap()
	if err != nil {
		t.Fatal(err)
	}
	merged := mergeConfigFile(defaults, defaults, path, true)
	if schedule, exists := configPathValue(merged, "scheduler.backup_daily.schedule"); !exists || schedule != "@every 4h" {
		t.Fatalf("read-only legacy fallback schedule = %v, exists=%t", schedule, exists)
	}
	if _, exists := configPathValue(merged, "server.schedule"); exists {
		t.Fatal("legacy key was not normalized in memory")
	}
}

func TestLegacySchedulerReadOnlyAliasCannotOverrideCanonicalAcrossLayers(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(filepath.Join(configDir, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(base, []byte("scheduler:\n  backup_daily:\n    schedule: '@every 3h'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	legacyPath := filepath.Join(configDir, "server.d", "10-legacy.yml")
	target := filepath.Join(root, "readonly.yml")
	if err := os.WriteFile(target, []byte("server:\n  schedule:\n    backup_daily: '@every 2h'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, legacyPath); err != nil {
		t.Skipf("create symlink fixture: %v", err)
	}
	files := []string{base, legacyPath}
	canonical := schedulerCanonicalDestinations(files)
	if err := migrateLegacySchedulerConfig(files); err == nil {
		t.Fatal("migration unexpectedly wrote through a symlink")
	}
	defaults, err := defaultConfigMap()
	if err != nil {
		t.Fatal(err)
	}
	merged := mergeConfigFileWithSchedulerDestinations(defaults, defaults, base, true, canonical, nil)
	merged = mergeConfigFileWithSchedulerDestinations(merged, defaults, legacyPath, true, canonical, nil)
	if schedule, exists := configPathValue(merged, "scheduler.backup_daily.schedule"); !exists || schedule != "@every 3h" {
		t.Fatalf("canonical schedule was overridden by the read-only alias: %v, exists=%t", schedule, exists)
	}
}
