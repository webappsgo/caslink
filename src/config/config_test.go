package config

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func testStringFromBytes(values ...byte) string {
	return string(values)
}

func TestProxySettingsUseCanonicalRootAndMigrateLegacyKeys(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.TrustedProxies.Additional = []string{"192.0.2.1", "192.0.2.0/24"}
	cfg.Server.TrustedProxies.ClientIPHeader = "X-Forwarded-For"
	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "proxy:\n    trusted:") || !strings.Contains(string(data), "ip_header: X-Forwarded-For") || strings.Contains(string(data), "trusted_proxies:") {
		t.Fatalf("proxy settings did not use canonical root keys:\n%s", data)
	}
	var decoded ServerConfig
	if err := yaml.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Server.TrustedProxies.Additional) != 2 || decoded.Server.TrustedProxies.Additional[0] != "192.0.2.1" || decoded.Server.TrustedProxies.ClientIPHeader != "X-Forwarded-For" {
		t.Fatalf("canonical proxy settings did not round-trip: %+v", decoded.Server.TrustedProxies)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	legacy := []byte("server:\n  trusted_proxies:\n    additional: [192.0.2.1]\n    client_ip_header: X-Real-IP\nproxy:\n  trusted: [198.51.100.1]\n")
	if err := os.WriteFile(path, legacy, 0600); err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacyProxyConfig([]string{path}); err != nil {
		t.Fatal(err)
	}
	migrated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil || !bytes.Equal(backup, legacy) {
		t.Fatalf("legacy backup mismatch: err=%v data=%q", err, backup)
	}
	if strings.Contains(string(migrated), "trusted_proxies:") || !strings.Contains(string(migrated), "198.51.100.1") || !strings.Contains(string(migrated), "X-Real-IP") || strings.Contains(string(migrated), "192.0.2.1") {
		t.Fatalf("migration failed precedence/removal contract:\n%s", migrated)
	}

	legacyOnlyPath := filepath.Join(dir, "server.d", "network.yml")
	if err := os.Mkdir(filepath.Dir(legacyOnlyPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyOnlyPath, []byte("server:\n  trusted_proxies:\n    additional: [203.0.113.8]\n    client_ip_header: X-Forwarded-For\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacyProxyConfig([]string{legacyOnlyPath}); err != nil {
		t.Fatal(err)
	}
	var legacyDecoded ServerConfig
	legacyData, err := os.ReadFile(legacyOnlyPath)
	if err != nil || yaml.Unmarshal(legacyData, &legacyDecoded) != nil {
		t.Fatalf("read migrated drop-in: err=%v", err)
	}
	if len(legacyDecoded.Server.TrustedProxies.Additional) != 1 || legacyDecoded.Server.TrustedProxies.Additional[0] != "203.0.113.8" || legacyDecoded.Server.TrustedProxies.ClientIPHeader != "X-Forwarded-For" {
		t.Fatalf("legacy-only proxy values were not migrated: %+v", legacyDecoded.Server.TrustedProxies)
	}

	unknownPath := filepath.Join(dir, "server.d", "unknown.yml")
	unknown := []byte("server:\n  trusted_proxies:\n    future_option: keep-me\n")
	if err := os.WriteFile(unknownPath, unknown, 0600); err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacyProxyConfig([]string{unknownPath}); err != nil {
		t.Fatal(err)
	}
	kept, err := os.ReadFile(unknownPath)
	if err != nil || !bytes.Equal(kept, unknown) {
		t.Fatalf("unknown legacy key was changed: err=%v data=%q", err, kept)
	}
}

func TestInvalidProxyFileValueUsesLowerLayer(t *testing.T) {
	defaultsBytes, err := yaml.Marshal(DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	var defaults map[string]any
	if err := yaml.Unmarshal(defaultsBytes, &defaults); err != nil {
		t.Fatal(err)
	}
	var lower map[string]any
	if err := yaml.Unmarshal([]byte("proxy:\n  trusted: [192.0.2.0/24]\n"), &lower); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "override.yml")
	if err := os.WriteFile(path, []byte("proxy:\n  trusted: [proxy.example.test]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got := mergeConfigFile(lower, defaults, path, false)
	raw, exists := configPathValue(got, "proxy.trusted")
	if !exists {
		t.Fatal("proxy.trusted missing from merged configuration")
	}
	var entries []string
	encoded, err := yaml.Marshal(raw)
	if err != nil || yaml.Unmarshal(encoded, &entries) != nil {
		t.Fatalf("decode merged proxy list: err=%v value=%v", err, raw)
	}
	if len(entries) != 1 || entries[0] != "192.0.2.0/24" {
		t.Fatalf("invalid higher-layer proxy value displaced lower layer: %v", entries)
	}
}

func TestLegacyProxyLayerFallbackUsesCanonicalValuesFirst(t *testing.T) {
	layer := map[string]any{
		"server": map[string]any{"trusted_proxies": map[string]any{"additional": []any{"192.0.2.1"}, "client_ip_header": "X-Real-IP"}},
		"proxy":  map[string]any{"trusted": []any{"198.51.100.1"}},
	}
	normalizeLegacyProxyLayer(layer)
	proxy := layer["proxy"].(map[string]any)
	if got := proxy["trusted"].([]any); len(got) != 1 || got[0] != "198.51.100.1" {
		t.Fatalf("legacy value overrode canonical trusted list: %v", got)
	}
	if proxy["ip_header"] != "X-Real-IP" {
		t.Fatalf("legacy header fallback = %#v, want X-Real-IP", proxy["ip_header"])
	}
	if _, exists := layer["server"].(map[string]any)["trusted_proxies"]; exists {
		t.Fatal("legacy proxy section remained in normalized layer")
	}
}

func TestDatabasePathIsNotExposedAsConfiguration(t *testing.T) {
	data, err := yaml.Marshal(DefaultConfig())
	if err != nil {
		t.Fatalf("marshal default configuration: %v", err)
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		t.Fatalf("unmarshal default configuration: %v", err)
	}
	database, ok := root["db"].(map[string]any)
	if !ok {
		t.Fatal("default configuration has no root db section")
	}
	for key, expected := range map[string]any{"driver": "sqlite", "host": "localhost", "name": "caslink", "username": "caslink"} {
		if database[key] != expected {
			t.Errorf("default db.%s = %#v, want %#v", key, database[key], expected)
		}
	}
	if _, exists := database["port"]; exists {
		t.Fatal("empty default db.port was emitted as a configured value")
	}
	if _, ok := database["path"]; ok {
		t.Fatal("unspecified db.path was emitted in the default configuration")
	}
	if server, ok := root["server"].(map[string]any); ok {
		if _, exists := server["database"]; exists {
			t.Fatal("legacy server.database section was emitted in the default configuration")
		}
	}
}

func TestDefaultWebAndAdminMFASettingsMatchSpec(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Web.CORS != "*" {
		t.Fatalf("default web.cors = %q; want *", cfg.Web.CORS)
	}
	if cfg.Server.Security.MFA.Enabled {
		t.Fatal("admin MFA requirement should default off")
	}
	if len(cfg.Server.Security.MFA.Methods) != 2 || cfg.Server.Security.MFA.Methods[0] != "totp" || cfg.Server.Security.MFA.Methods[1] != "passkey" {
		t.Fatalf("default security.mfa.methods = %v; want TOTP and passkey", cfg.Server.Security.MFA.Methods)
	}
}

func TestI2PFixedValuesAreNotSerializedAsSettings(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.I2P.SetEnabled(false, true)
	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		t.Fatalf("decode marshaled config: %v", err)
	}
	server := root["server"].(map[string]any)
	i2p := server["i2p"].(map[string]any)
	for _, key := range []string{"virtual_port", "inbound_length", "outbound_length", "inbound_quantity", "outbound_quantity", "signature_type", "bootstrap_timeout"} {
		if _, exists := i2p[key]; exists {
			t.Errorf("fixed I2P value %q was serialized as a setting", key)
		}
	}
	for _, key := range []string{"enabled", "expose", "binary", "sam_address"} {
		if _, exists := i2p[key]; !exists {
			t.Errorf("configurable I2P setting %q is missing", key)
		}
	}
}

func TestDirectoryPathsHonorFlagEnvironmentAndConfigurationPrecedence(t *testing.T) {
	for _, name := range []string{"CONFIG_DIR", "DATA_DIR", "CACHE_DIR", "LOG_DIR", "BACKUP_DIR", "DATABASE_DIR"} {
		t.Setenv(name, "")
	}
	configDir := t.TempDir()
	filePaths := map[string]string{
		"data":   filepath.Join(configDir, "file-data"),
		"cache":  filepath.Join(configDir, "file-cache"),
		"log":    filepath.Join(configDir, "file-log"),
		"backup": filepath.Join(configDir, "file-backup"),
	}
	contents := "data:\n  dir: " + filePaths["data"] + "\ncache:\n  dir: " + filePaths["cache"] + "\nlog:\n  dir: " + filePaths["log"] + "\nbackup:\n  dir: " + filePaths["backup"] + "\n"
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load([]string{"--config", configDir})
	if err != nil {
		t.Fatalf("load file directory settings: %v", err)
	}
	if loaded.Paths.Data != filePaths["data"] || loaded.Paths.Cache != filePaths["cache"] || loaded.Paths.Log != filePaths["log"] || loaded.Paths.Backup != filePaths["backup"] {
		t.Fatalf("file directory settings were not applied: %+v", loaded.Paths)
	}
	if loaded.Paths.DataSource != "config" || loaded.Paths.CacheSource != "config" || loaded.Paths.LogSource != "config" || loaded.Paths.BackupSource != "config" {
		t.Fatalf("file directory sources were not retained: %+v", loaded.Paths)
	}
	if loaded.Paths.ConfigSource != "flag" {
		t.Fatalf("config directory source = %q, want flag", loaded.Paths.ConfigSource)
	}

	envData := filepath.Join(configDir, "env-data")
	t.Setenv("DATA_DIR", envData)
	envLoaded, err := Load([]string{"--config", configDir})
	if err != nil {
		t.Fatalf("load environment directory override: %v", err)
	}
	if envLoaded.Paths.Data != envData || envLoaded.Paths.DataSource != "env" {
		t.Fatalf("environment data directory = (%q,%q), want (%q,env)", envLoaded.Paths.Data, envLoaded.Paths.DataSource, envData)
	}

	flagData := filepath.Join(configDir, "flag-data")
	flagLoaded, err := Load([]string{"--config", configDir, "--data", flagData})
	if err != nil {
		t.Fatalf("load command-line directory override: %v", err)
	}
	if flagLoaded.Paths.Data != flagData || flagLoaded.Paths.DataSource != "flag" {
		t.Fatalf("flag data directory = (%q,%q), want (%q,flag)", flagLoaded.Paths.Data, flagLoaded.Paths.DataSource, flagData)
	}
}

func TestDirectoryPathsReloadOnlyWhenNotOverriddenAtStartup(t *testing.T) {
	for _, name := range []string{"CONFIG_DIR", "DATA_DIR", "CACHE_DIR", "LOG_DIR", "BACKUP_DIR", "DATABASE_DIR"} {
		t.Setenv(name, "")
	}
	configDir := t.TempDir()
	serverPath := filepath.Join(configDir, "server.yml")
	firstData := filepath.Join(configDir, "data-one")
	if err := os.WriteFile(serverPath, []byte("data:\n  dir: "+firstData+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	startup, err := Load([]string{"--config", configDir})
	if err != nil {
		t.Fatalf("load initial paths: %v", err)
	}
	secondData := filepath.Join(configDir, "data-two")
	if err := os.WriteFile(serverPath, []byte("data:\n  dir: "+secondData+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	updated := ResolveServerPathsForReload(configDir, startup.Paths)
	if updated.Data != secondData || updated.DataSource != "config" {
		t.Fatalf("reloaded data path = (%q,%q), want (%q,config)", updated.Data, updated.DataSource, secondData)
	}

	flagData := filepath.Join(configDir, "flag-data")
	flagStartup, err := Load([]string{"--config", configDir, "--data", flagData})
	if err != nil {
		t.Fatalf("load flag paths: %v", err)
	}
	if err := os.WriteFile(serverPath, []byte("data:\n  dir: "+secondData+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	flagReload := ResolveServerPathsForReload(configDir, flagStartup.Paths)
	if flagReload.Data != flagData || flagReload.DataSource != "flag" {
		t.Fatalf("reloaded flag data path = (%q,%q), want (%q,flag)", flagReload.Data, flagReload.DataSource, flagData)
	}
}

func TestDirectoryDropInsUseFilenameOrder(t *testing.T) {
	for _, name := range []string{"CONFIG_DIR", "DATA_DIR", "CACHE_DIR", "LOG_DIR", "BACKUP_DIR", "DATABASE_DIR"} {
		t.Setenv(name, "")
	}
	configDir := t.TempDir()
	baseData := filepath.Join(configDir, "base-data")
	dropInData := filepath.Join(configDir, "drop-in-data")
	lastData := filepath.Join(configDir, "last-data")
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("data:\n  dir: "+baseData+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "10-paths.yml"), []byte("data:\n  dir: "+dropInData+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "20-paths.yml"), []byte("data:\n  dir: "+lastData+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load([]string{"--config", configDir})
	if err != nil {
		t.Fatalf("load ordered directory settings: %v", err)
	}
	if loaded.Paths.Data != lastData {
		t.Fatalf("data directory = %q, want last drop-in %q", loaded.Paths.Data, lastData)
	}
}

func TestLoadRepairsPrivateConfigurationModesBeforeReadingDirectoryValues(t *testing.T) {
	for _, name := range []string{"CONFIG_DIR", "DATA_DIR", "CACHE_DIR", "LOG_DIR", "BACKUP_DIR", "DATABASE_DIR"} {
		t.Setenv(name, "")
	}
	configDir := t.TempDir()
	dataDir := filepath.Join(configDir, "private-data")
	serverPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(serverPath, []byte("data:\n  dir: "+dataDir+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.Mkdir(dropInDir, 0755); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(dropInDir, "10-extra.yml")
	if err := os.WriteFile(dropInPath, []byte("cache:\n  dir: "+filepath.Join(configDir, "private-cache")+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load([]string{"--config", configDir}); err != nil {
		t.Fatalf("load directory settings after permission repair: %v", err)
	}
	for path, want := range map[string]os.FileMode{serverPath: 0600, dropInDir: 0700, dropInPath: 0600} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("mode %s = %04o, want %04o", path, got, want)
		}
	}
}

func TestLegacyServerDatabaseMigratesToRootDB(t *testing.T) {
	dir := t.TempDir()
	serverPath := filepath.Join(dir, "server.yml")
	original := "# Keep this operator comment.\nserver:\n  database:\n    driver: postgres\n    host: db.example.test\n"
	if err := os.WriteFile(serverPath, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("load legacy database config: %v", err)
	}
	if cfg.Server.Database.Driver != "postgres" || cfg.Server.Database.Host != "db.example.test" {
		t.Fatalf("migrated database = %+v", cfg.Server.Database)
	}
	backup, err := os.ReadFile(serverPath + ".bak")
	if err != nil || string(backup) != original {
		t.Fatalf("legacy backup = %q, err=%v; want original bytes", backup, err)
	}
	data, err := os.ReadFile(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "db:\n") || strings.Contains(string(data), "database:") {
		t.Fatalf("active config did not use root db section: %s", data)
	}
}

func TestMalformedLegacyServerDatabaseFallsBackToDefault(t *testing.T) {
	dir := t.TempDir()
	serverPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(serverPath, []byte("server:\n  database: malformed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("load malformed legacy database config: %v", err)
	}
	if cfg.Server.Database.Driver != "sqlite" {
		t.Fatalf("malformed legacy database replaced the default: %+v", cfg.Server.Database)
	}
}

func TestNormalizeLegacyDatabaseLayerLeavesMalformedSectionUntouched(t *testing.T) {
	layer := map[string]any{"server": map[string]any{"database": "malformed"}}
	normalizeLegacyDatabaseLayer(layer, nil)
	server := layer["server"].(map[string]any)
	if server["database"] != "malformed" {
		t.Fatal("malformed legacy database value was removed from the source layer")
	}
	if _, exists := layer["db"]; exists {
		t.Fatal("malformed legacy database value was normalized as canonical db")
	}
}

func TestCanonicalRootDBWinsOverLegacyServerDatabase(t *testing.T) {
	dir := t.TempDir()
	serverPath := filepath.Join(dir, "server.yml")
	input := "server:\n  database:\n    driver: mysql\n    host: old.example.test\ndb:\n  driver: postgres\n  host: new.example.test\n"
	if err := os.WriteFile(serverPath, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("load mixed database config: %v", err)
	}
	if cfg.Server.Database.Driver != "postgres" || cfg.Server.Database.Host != "new.example.test" {
		t.Fatalf("database = %+v, want canonical db values", cfg.Server.Database)
	}
}

func TestLegacyRootDBAliasesNormalizeAndMigrate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	original := "# Preserve this comment.\ndb:\n  type: postgres\n  primary:\n    host: old.example.test\n    username: app\n"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacyDatabaseConfig([]string{path}); err != nil {
		t.Fatalf("migrate db aliases: %v", err)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil || string(backup) != original {
		t.Fatalf("backup=%q err=%v", backup, err)
	}
	layer, _, _, ok := loadConfigLayer(path, true)
	if !ok {
		t.Fatal("migrated config did not load")
	}
	normalizeLegacyDatabaseLayer(layer, nil)
	db := layer["db"].(map[string]any)
	if db["driver"] != "postgres" || db["host"] != "old.example.test" || db["username"] != "app" {
		t.Fatalf("normalized db = %#v", db)
	}
	if _, exists := db["type"]; exists {
		t.Fatal("legacy db.type remains")
	}
	if _, exists := db["primary"]; exists {
		t.Fatal("legacy db.primary remains")
	}
	data, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(data), "primary:") || strings.Contains(string(data), "type:") {
		t.Fatalf("active file retains aliases: %s err=%v", data, err)
	}
}

func TestCanonicalRootDBAliasDestinationsWin(t *testing.T) {
	files := []string{}
	layer := map[string]any{"db": map[string]any{"type": "mysql", "driver": "postgres", "primary": map[string]any{"host": "legacy"}, "host": "canonical"}}
	normalizeLegacyDatabaseLayer(layer, databaseCanonicalDestinations(files))
	db := layer["db"].(map[string]any)
	if db["driver"] != "postgres" || db["host"] != "canonical" {
		t.Fatalf("canonical values lost: %#v", db)
	}
}

func TestMalformedRootDBPrimaryAliasIsRetained(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	original := "db:\n  primary: malformed\n"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacyDatabaseConfig([]string{path}); err != nil {
		t.Fatalf("migrate malformed db.primary: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != original {
		t.Fatalf("malformed alias changed: %s", data)
	}
	if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("unexpected backup for unchanged malformed alias: %v", err)
	}
}

func TestCanonicalMetricsRootSecretsNormalizeToRuntimeConfig(t *testing.T) {
	layer := map[string]any{"metrics": map[string]any{"enabled": true, "prometheus": map[string]any{"token": "p"}, "loki": map[string]any{"token": map[string]any{"pull": "l"}}}}
	normalizeMetricsLayer(layer)
	if _, exists := layer["metrics"]; exists {
		t.Fatal("root metrics section was not normalized")
	}
	server := layer["server"].(map[string]any)
	metrics := server["metrics"].(map[string]any)
	if metrics["enabled"] != true || metrics["prometheus"].(map[string]any)["token"] != "p" || metrics["loki"].(map[string]any)["token"].(map[string]any)["pull"] != "l" {
		t.Fatalf("runtime metrics = %#v", metrics)
	}
}

func TestLegacyMetricsSectionMigratesSettingsAndTokens(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	original := "# Keep the metrics migration source.\nserver:\n  metrics:\n    enabled: true\n    include_system: false\n    auth:\n      tokens:\n        prometheus: old-prom\n        grafana: old-graf\n        loki: old-loki\nmetrics:\n  enabled: false\n  include_system: true\n"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("load legacy metrics config: %v", err)
	}
	if cfg.Server.Metrics.Enabled || !cfg.Server.Metrics.IncludeSystem {
		active, _ := os.ReadFile(path)
		t.Fatalf("metrics config = %+v; canonical values must win; active config: %s", cfg.Server.Metrics, active)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil || string(backup) != original {
		t.Fatalf("metrics backup = %q, err=%v", backup, err)
	}
	active, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(active), "server:\n  metrics:") || strings.Contains(string(active), "auth:\n      tokens:") {
		t.Fatalf("legacy metrics section remains active: %s", active)
	}
	for key, want := range map[string]string{"metrics.prometheus.token": "old-prom", "metrics.grafana.token": "old-graf", "metrics.loki.token.pull": "old-loki"} {
		got, exists, err := GetSecretValue(dir, key)
		if err != nil || !exists || got != want {
			t.Errorf("%s = (%q,%v,%v), want %q", key, got, exists, err, want)
		}
	}
}

func TestLegacySingleLokiTokenMigratesToPushSecret(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("metrics:\n  loki:\n    token: old-loki-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacyMetricsConfig([]string{path}, dir); err != nil {
		t.Fatalf("migrate old Loki token: %v", err)
	}
	got, exists, err := GetSecretValue(dir, "metrics.loki.token.push")
	if err != nil || !exists || got != "old-loki-token" {
		t.Fatalf("Loki push token = (%q,%v,%v)", got, exists, err)
	}
}

func TestCanonicalMetricsSecretWinsLegacyConfigToken(t *testing.T) {
	dir := t.TempDir()
	serverPath := filepath.Join(dir, "server.yml")
	secretsPath := filepath.Join(dir, "secrets.yml")
	if err := os.WriteFile(serverPath, []byte("server:\n  metrics:\n    auth:\n      tokens:\n        prometheus: legacy-prom\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretsPath, []byte("metrics:\n  prometheus:\n    token: canonical-prom\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacyMetricsConfig([]string{serverPath}, dir); err != nil {
		t.Fatalf("migrate legacy metrics token: %v", err)
	}
	got, exists, err := GetSecretValue(dir, "metrics.prometheus.token")
	if err != nil || !exists || got != "canonical-prom" {
		t.Fatalf("canonical metrics token = (%q,%v,%v)", got, exists, err)
	}
}

func TestLegacyMetricsSecretWinsLegacyConfigToken(t *testing.T) {
	dir := t.TempDir()
	serverPath := filepath.Join(dir, "server.yml")
	secretsPath := filepath.Join(dir, "secrets.yml")
	if err := os.WriteFile(serverPath, []byte("server:\n  metrics:\n    auth:\n      tokens:\n        prometheus: config-prom\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretsPath, []byte("server:\n  metrics:\n    auth:\n      tokens:\n        prometheus: secret-prom\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacyMetricsConfig([]string{serverPath}, dir); err != nil {
		t.Fatalf("migrate legacy metrics token: %v", err)
	}
	got, exists, err := GetSecretValue(dir, "metrics.prometheus.token")
	if err != nil || !exists || got != "secret-prom" {
		t.Fatalf("migrated metrics token = (%q,%v,%v)", got, exists, err)
	}
}

func TestSetCanonicalMetricsConfigWritesRootNamespace(t *testing.T) {
	dir := t.TempDir()
	if err := SetConfigValues(dir, map[string]any{"metrics.enabled": true}); err != nil {
		t.Fatalf("write root metrics config: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "metrics:") || strings.Contains(string(data), "server:\n  metrics:") {
		t.Fatalf("metrics settings were not written under the canonical root: %s", data)
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("load root metrics config: %v", err)
	}
	if !cfg.Server.Metrics.Enabled {
		t.Fatal("root metrics.enabled was not applied")
	}
}

func TestLegacyServerDatabaseSecretIsReadFromSecretsFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("db:\n  driver: postgres\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte("server:\n  database:\n    password: legacy-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("load legacy database secret: %v", err)
	}
	if cfg.Server.Database.Password != "legacy-secret" {
		t.Fatal("legacy database secret was not read from secrets.yml")
	}
}

func TestCVEAPIKeyMigratesFromServerConfigToSecrets(t *testing.T) {
	dir := t.TempDir()
	serverPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(serverPath, []byte("data:\n  cve:\n    api_key: test-nvd-key\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.Data.CVE.APIKey != "test-nvd-key" {
		t.Fatalf("loaded NVD API key = %q", cfg.Data.CVE.APIKey)
	}
	secrets, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secrets), "test-nvd-key") || !strings.Contains(string(secrets), "data:") {
		t.Fatalf("NVD key not stored in root data secrets: %s", secrets)
	}
	server, err := os.ReadFile(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(server), "test-nvd-key") {
		t.Fatalf("NVD key remains in server.yml: %s", server)
	}
	backup, err := os.ReadFile(serverPath + ".bak")
	if err != nil || !strings.Contains(string(backup), "test-nvd-key") {
		t.Fatalf("source backup missing original credential: %s err=%v", backup, err)
	}
}

func TestCVEAPIKeyMigrationKeepsLastSourcePrecedence(t *testing.T) {
	dir := t.TempDir()
	serverPath := filepath.Join(dir, "server.yml")
	dropInPath := filepath.Join(dir, "20-override.yml")
	if err := os.WriteFile(serverPath, []byte("data:\n  cve:\n    api_key: base-key\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropInPath, []byte("data:\n  cve:\n    api_key: override-key\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := *DefaultConfig()
	if err := migrateCVEAPIKey(dir, []string{serverPath, dropInPath}, &cfg); err != nil {
		t.Fatalf("migrate NVD API key: %v", err)
	}
	if cfg.Data.CVE.APIKey != "override-key" {
		t.Fatalf("loaded NVD API key = %q, want final source value", cfg.Data.CVE.APIKey)
	}
	stored, found, err := GetSecretValue(dir, "data.cve.api_key")
	if err != nil || !found || stored != "override-key" {
		t.Fatalf("stored NVD API key = %q, found=%t, err=%v", stored, found, err)
	}
	for _, path := range []string{serverPath, dropInPath} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "base-key") || strings.Contains(string(data), "override-key") {
			t.Fatalf("NVD API key remains in %s: %s", path, data)
		}
	}
}

func TestRemoteDatabaseMirrorDefaultsAreConfiguredWithoutEnableSwitch(t *testing.T) {
	data, err := yaml.Marshal(DefaultConfig())
	if err != nil {
		t.Fatalf("marshal default configuration: %v", err)
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		t.Fatalf("unmarshal default configuration: %v", err)
	}
	database, ok := root["db"].(map[string]any)
	if !ok {
		t.Fatal("default configuration has no root database section")
	}
	cache, ok := database["cache"].(map[string]any)
	if !ok {
		t.Fatal("database defaults have no local mirror configuration")
	}
	if cache["path"] != "{data_dir}/db/cache.db" || cache["sync_interval"] != "30s" || cache["max_age"] != "1h" {
		t.Fatalf("database mirror defaults = %#v", cache)
	}
	if _, exists := cache["enabled"]; exists {
		t.Fatal("local mirror defaults must not expose an enabled switch")
	}
	if _, exists := cache["offline_mode"]; exists {
		t.Fatal("local mirror defaults must not expose an offline_mode switch")
	}
}

func TestLoadNormalizesAndDeduplicatesDomains(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DOMAIN", "https://MyApp.com:8443/path?source=env#top,myapp.com.,ftp://invalid.example.com")
	contents := "server:\n  mode: production\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("LoadServerConfigFromDir: %v", err)
	}
	if len(cfg.Server.Domains) != 1 || cfg.Server.Domains[0] != "myapp.com" {
		t.Fatalf("loaded DOMAIN entries = %v, want [myapp.com]", cfg.Server.Domains)
	}
}

func TestSchedulerDefaultsExposeOnlyPerTaskConfiguration(t *testing.T) {
	data, err := yaml.Marshal(DefaultConfig().Server.Scheduler)
	if err != nil {
		t.Fatalf("marshal scheduler defaults: %v", err)
	}
	var scheduler map[string]any
	if err := yaml.Unmarshal(data, &scheduler); err != nil {
		t.Fatalf("unmarshal scheduler defaults: %v", err)
	}
	for _, key := range []string{"session_cleanup_cron", "geoip_update_enabled", "healthcheck_cron", "max_retries", "retry_delay"} {
		if _, exists := scheduler[key]; exists {
			t.Errorf("obsolete flat scheduler field %q was emitted", key)
		}
	}
	probe, ok := scheduler["health_probe"].(map[string]any)
	if !ok || probe["schedule"] != "@every 30s" || probe["enabled"] != true {
		t.Fatalf("health_probe defaults = %#v, want enabled @every 30s", scheduler["health_probe"])
	}
}

func TestClusterPruneAfterParsingAndValidation(t *testing.T) {
	for _, test := range []struct {
		value string
		want  time.Duration
		valid bool
	}{
		{value: "0", want: 0, valid: true},
		{value: "1m", want: time.Minute, valid: true},
		{value: "60m", want: time.Hour, valid: true},
		{value: "2d", want: 48 * time.Hour, valid: true},
		{value: "2", want: 2 * time.Hour, valid: true},
		{value: "59s", valid: false},
		{value: "", valid: false},
		{value: "invalid", valid: false},
	} {
		got, valid := ParseClusterPruneAfter(test.value)
		if got != test.want || valid != test.valid {
			t.Errorf("ParseClusterPruneAfter(%q) = %s, %t; want %s, %t", test.value, got, valid, test.want, test.valid)
		}
	}
	cfg := DefaultConfig()
	cfg.Server.Cluster.PruneAfter = "59s"
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if cfg.Server.Cluster.PruneAfter != "1h" {
		t.Fatalf("invalid prune_after default = %q, want 1h", cfg.Server.Cluster.PruneAfter)
	}
}

func TestSchedulerConfigUsesPerTaskPolicies(t *testing.T) {
	data, err := yaml.Marshal(DefaultConfig())
	if err != nil {
		t.Fatalf("marshal default configuration: %v", err)
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		t.Fatalf("unmarshal default configuration: %v", err)
	}
	scheduler := root["scheduler"].(map[string]any)
	for _, key := range []string{"enabled", "max_retries", "retry_delay"} {
		if _, ok := scheduler[key]; ok {
			t.Errorf("obsolete scheduler.%s was emitted", key)
		}
	}
	for id, raw := range scheduler {
		if id == "timezone" || id == "catch_up_window" {
			continue
		}
		fields := raw.(map[string]any)
		for _, key := range []string{"enabled", "schedule", "retry_on_fail", "retry_delay", "timeout"} {
			if _, ok := fields[key]; !ok {
				t.Errorf("task %s does not emit required field %s", id, key)
			}
		}
		if len(fields) != 5 {
			t.Errorf("task %s emitted %d fields, want the five AI.md task fields", id, len(fields))
		}
	}
}

func TestUnknownSchedulerTaskKeyIsIgnoredWithOneWarning(t *testing.T) {
	data := []byte("scheduler:\n  cve_update:\n    schedule: '0 5 * * *'\n    mystery: true\n")
	layer, _, err := parseConfigFile(data)
	if err != nil {
		t.Fatalf("parse scheduler layer: %v", err)
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("create warning capture pipe: %v", err)
	}
	previousStderr := os.Stderr
	os.Stderr = writer
	ignoreUnknownSchedulerTaskKeys(layer, "server.yml", data)
	if err := writer.Close(); err != nil {
		t.Fatalf("close warning capture pipe: %v", err)
	}
	os.Stderr = previousStderr
	defer func() {
		if err := reader.Close(); err != nil {
			t.Errorf("close warning capture pipe: %v", err)
		}
	}()
	warnings := make([]byte, 1024)
	n, err := reader.Read(warnings)
	if err != nil && n == 0 {
		t.Fatalf("read warning capture: %v", err)
	}
	output := string(warnings[:n])
	if strings.Count(output, "config: warning:") != 1 || !strings.Contains(output, "server.yml line 4 key scheduler.cve_update.mystery") {
		t.Fatalf("unknown task setting warning = %q", output)
	}
	if _, exists := configPathValue(layer, "scheduler.cve_update.mystery"); exists {
		t.Fatal("unknown task setting remained in the layer")
	}
}

func TestPrivacyConfigurationUsesAIYAMLKeys(t *testing.T) {
	cfg := DefaultConfig()
	if err := yaml.Unmarshal([]byte("server:\n  privacy:\n    consent:\n      policy:\n        version: v2\n"), cfg); err != nil {
		t.Fatalf("unmarshal nested privacy policy version: %v", err)
	}
	if got := cfg.Server.Privacy.Consent.Policy.Version; got != "v2" {
		t.Fatalf("privacy policy version = %q, want v2", got)
	}

	data, err := yaml.Marshal(DefaultConfig())
	if err != nil {
		t.Fatalf("marshal default configuration: %v", err)
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		t.Fatalf("unmarshal default configuration: %v", err)
	}
	server := root["server"].(map[string]any)
	privacy := server["privacy"].(map[string]any)
	if _, ok := privacy["content"]; ok {
		t.Fatal("built-in privacy page text was exposed as operator configuration")
	}
	consent := privacy["consent"].(map[string]any)
	if _, ok := consent["policy_version"]; ok {
		t.Fatal("flat consent policy_version was emitted instead of policy.version")
	}
	policy := consent["policy"].(map[string]any)
	if got := policy["version"]; got != "1" {
		t.Fatalf("default privacy policy version = %#v, want \"1\"", got)
	}
}

func TestLoadPrivacyInvalidLeafFallsBackToDefault(t *testing.T) {
	dir := t.TempDir()
	contents := "server:\n  privacy:\n    consent:\n      message: \"" + strings.Repeat("x", 2001) + "\"\n      policy:\n        version: \"2.0\"\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.Server.Privacy.Consent.Message != DefaultConfig().Server.Privacy.Consent.Message {
		t.Fatal("invalid consent.message did not fall back to its default")
	}
	if cfg.Server.Privacy.Consent.Policy.Version != "2.0" {
		t.Fatalf("valid sibling setting lost during fallback: %q", cfg.Server.Privacy.Consent.Policy.Version)
	}
}

func TestLoadInvalidPublicOriginFallsBackToUnset(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server:\n  public_origin: http://example.com\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.Server.PublicOrigin != "" {
		t.Fatalf("invalid server.public_origin = %q, want unset", cfg.Server.PublicOrigin)
	}
}

func TestContainerDependentDefaultsPreferServiceManagers(t *testing.T) {
	for _, name := range []string{"INVOCATION_ID", "RC_SVCNAME", "SVDIR", "S6_LOGGING", "container", "CONTAINER", "DOCKER_CONTAINER", "KUBERNETES_SERVICE_HOST"} {
		t.Setenv(name, "")
	}
	for _, tc := range []struct {
		name, variable, value, pid1, want string
	}{
		{name: "systemd environment", variable: "INVOCATION_ID", value: "test", pid1: "init", want: "systemd"},
		{name: "openrc environment", variable: "RC_SVCNAME", value: "caslink", pid1: "init", want: "openrc"},
		{name: "systemd init", pid1: "systemd", want: "systemd"},
		{name: "openrc init", pid1: "openrc-init", want: "openrc"},
		{name: "runit", variable: "SVDIR", value: "/service", pid1: "bash", want: "runit"},
		{name: "s6", variable: "S6_LOGGING", value: "1", pid1: "bash", want: "s6"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.variable != "" {
				t.Setenv(tc.variable, tc.value)
			}
			detector := func() bool { return true }
			if got := detectServiceManagerWith(detector, tc.pid1, false); got != tc.want {
				t.Fatalf("detectServiceManager() = %q, want %q", got, tc.want)
			}
		})
	}
	t.Setenv("container", "lxc")
	if got := detectServiceManagerWith(func() bool { return true }, "bash", false); got != "container" {
		t.Fatalf("container detection = %q, want container", got)
	}
}

func TestTorTimeoutConfigUsesIntegerSecondsAndReadsLegacyDurations(t *testing.T) {
	for _, input := range []struct {
		name                       string
		data                       string
		wantCircuit, wantBootstrap int
	}{
		{name: "integer seconds", data: "circuit_timeout: 60\nbootstrap_timeout: 180\n", wantCircuit: 60, wantBootstrap: 180},
		{name: "legacy duration values", data: "circuit_timeout: 60s\nbootstrap_timeout: 3m\n", wantCircuit: 60, wantBootstrap: 180},
	} {
		t.Run(input.name, func(t *testing.T) {
			var cfg TorConfig
			if err := yaml.Unmarshal([]byte(input.data), &cfg); err != nil {
				t.Fatal(err)
			}
			if cfg.CircuitTimeout != input.wantCircuit || cfg.BootstrapTimeout != input.wantBootstrap {
				t.Fatalf("timeouts = %d,%d, want %d,%d", cfg.CircuitTimeout, cfg.BootstrapTimeout, input.wantCircuit, input.wantBootstrap)
			}
		})
	}
}

func TestDualPortYAMLAndMigration(t *testing.T) {
	for _, input := range []string{"server:\n  port: \"8090,8443\"\n", "server:\n  port: 8090\n  https_port: 8443\n"} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadServerConfigFromDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Server.Port != 8090 || cfg.Server.HTTPSPort != 8443 {
			t.Fatalf("ports = %d,%d", cfg.Server.Port, cfg.Server.HTTPSPort)
		}
		data, err := os.ReadFile(filepath.Join(dir, "server.yml"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), `port: "8090,8443"`) {
			t.Fatalf("dual port was not serialized: %s", data)
		}
		if strings.Contains(input, "https_port:") {
			backup, err := os.ReadFile(filepath.Join(dir, "server.yml.bak"))
			if err != nil {
				t.Fatalf("read legacy HTTPS port backup: %v", err)
			}
			if string(backup) != input {
				t.Fatalf("legacy HTTPS port backup = %q, want %q", backup, input)
			}
			if strings.Contains(string(data), "https_port:") {
				t.Fatalf("legacy HTTPS port remains after migration: %s", data)
			}
		}
	}
	var cfg ServerSettings
	if err := yaml.Unmarshal([]byte("port: 8090\n"), &cfg); err != nil || cfg.Port != 8090 {
		t.Fatalf("integer YAML port: %+v, %v", cfg, err)
	}
}

func TestCustomDomainsConfigUsesProjectActivationAndDurationTTL(t *testing.T) {
	cfg := DefaultConfig()
	if !cfg.Server.Features.CustomDomains.Enabled {
		t.Fatal("SPEC-activated custom domains are disabled by default")
	}
	input := "server:\n  features:\n    custom_domains:\n      enabled: false\n      verification_ttl: 48h\n"
	if err := yaml.Unmarshal([]byte(input), cfg); err != nil {
		t.Fatalf("unmarshal custom-domain settings: %v", err)
	}
	if !cfg.Server.Features.CustomDomains.Enabled {
		t.Fatal("operator config disabled the SPEC-activated custom-domain feature")
	}
	if cfg.Server.Features.CustomDomains.VerificationTTL != 48*time.Hour {
		t.Fatalf("verification TTL = %s, want 48h", cfg.Server.Features.CustomDomains.VerificationTTL)
	}
	reservedExample := false
	for _, pattern := range cfg.Server.Features.CustomDomains.Reserved {
		reservedExample = reservedExample || pattern == "*.example"
	}
	if !reservedExample {
		t.Fatal("built-in reserved domain patterns omit *.example")
	}
}

func TestLoadInvalidCustomDomainTTLUsesDefault(t *testing.T) {
	dir := t.TempDir()
	input := "server:\n  features:\n    custom_domains:\n      verification_ttl: invalid\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("load invalid custom-domain TTL: %v", err)
	}
	if got := cfg.Server.Features.CustomDomains.VerificationTTL; got != 24*time.Hour {
		t.Fatalf("verification TTL fallback = %s, want 24h", got)
	}
}

func TestGeoIPSchedulerSettingsUseRootConfigAndMigrateLegacyKeys(t *testing.T) {
	t.Run("root scheduler configuration", func(t *testing.T) {
		dir := t.TempDir()
		cfg := DefaultConfig()
		if err := Save(dir, cfg); err != nil {
			t.Fatalf("Save defaults: %v", err)
		}
		if err := SetDropInValue(dir, "scheduler.yml", []string{"scheduler", "geoip_update", "schedule"}, "15 4 * * 1"); err != nil {
			t.Fatalf("set nested schedule: %v", err)
		}
		if err := SetDropInValue(dir, "scheduler.yml", []string{"scheduler", "geoip_update", "enabled"}, false); err != nil {
			t.Fatalf("set nested enabled: %v", err)
		}
		if err := SetDropInValue(dir, "scheduler.yml", []string{"scheduler", "geoip_update", "retry_on_fail"}, true); err != nil {
			t.Fatalf("set nested retry policy: %v", err)
		}
		if err := SetDropInValue(dir, "scheduler.yml", []string{"scheduler", "geoip_update", "retry_delay"}, "5m"); err != nil {
			t.Fatalf("set nested retry delay: %v", err)
		}
		if err := SetDropInValue(dir, "scheduler.yml", []string{"scheduler", "geoip_update", "timeout"}, "2h"); err != nil {
			t.Fatalf("set nested timeout: %v", err)
		}
		loaded, err := LoadServerConfigFromDir(dir)
		if err != nil {
			t.Fatalf("LoadServerConfigFromDir: %v", err)
		}
		if loaded.Server.Scheduler.GeoIPUpdateCron != "15 4 * * 1" || loaded.Server.Scheduler.GeoIPUpdateEnabled {
			t.Fatalf("effective GeoIP schedule = %q enabled=%t", loaded.Server.Scheduler.GeoIPUpdateCron, loaded.Server.Scheduler.GeoIPUpdateEnabled)
		}
		if task := loaded.Server.Scheduler.Tasks["geoip_update"]; task.Schedule != "15 4 * * 1" || task.Enabled || !task.RetryOnFail || task.RetryDelay != "5m" || task.Timeout != "2h" {
			t.Fatalf("canonical GeoIP task = %+v", task)
		}
	})

	t.Run("legacy flat configuration migrates on save", func(t *testing.T) {
		dir := t.TempDir()
		legacy := "server:\n  scheduler:\n    geoip_update_cron: \"30 5 * * 2\"\n    geoip_update_enabled: false\n"
		if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(legacy), 0600); err != nil {
			t.Fatal(err)
		}
		loaded, err := LoadServerConfigFromDir(dir)
		if err != nil {
			t.Fatalf("LoadServerConfigFromDir: %v", err)
		}
		if task := loaded.Server.Scheduler.Tasks["geoip_update"]; task.Schedule != "30 5 * * 2" || task.Enabled {
			t.Fatalf("migrated GeoIP task = %+v", task)
		}
		if err := Save(dir, loaded); err != nil {
			t.Fatalf("Save migrated configuration: %v", err)
		}
		data, err := os.ReadFile(filepath.Join(dir, "server.yml"))
		if err != nil {
			t.Fatal(err)
		}
		var saved ServerConfig
		if err := yaml.Unmarshal(data, &saved); err != nil {
			t.Fatalf("decode saved config: %v", err)
		}
		if task := saved.Server.Scheduler.Tasks["geoip_update"]; task.Schedule != "30 5 * * 2" || task.Enabled {
			t.Fatalf("canonical nested settings missing after migration: %+v", task)
		}
		text := string(data)
		if strings.Contains(text, "geoip_update_cron:") || strings.Contains(text, "geoip_update_enabled:") {
			t.Fatalf("legacy flat settings remain after migration:\n%s", text)
		}
	})
}

func TestOutputPreferencesLoadAndValidate(t *testing.T) {
	t.Setenv("CASLINK_OUTPUT_COLOR", "")
	t.Setenv("CASLINK_OUTPUT_EMOJI", "")
	dir := t.TempDir()
	contents := "output:\n  color: yes\n  emoji: false\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Output.Color != "yes" || cfg.Output.Emoji == nil || *cfg.Output.Emoji {
		t.Fatalf("output preferences = color:%q emoji:%v", cfg.Output.Color, cfg.Output.Emoji)
	}
	cfg.Output.Color = "invalid"
	if err := Validate(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Output.Color != "auto" {
		t.Fatalf("invalid output.color normalized to %q, want auto", cfg.Output.Color)
	}
}

func TestOrganizationSettingsUseServerOrgsPath(t *testing.T) {
	var cfg ServerSettings
	input := "orgs:\n  enabled: true\n  creation:\n    mode: invite\n  invites:\n    expiration_days: 14\n  tokens:\n    expiration_days: 90\n    max_expiry_days: 365\n"
	if err := yaml.Unmarshal([]byte(input), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Orgs.Creation.Mode != "invite" || cfg.Orgs.Invites.ExpirationDays != 14 || cfg.Orgs.Tokens.MaxExpiryDays != 365 {
		t.Fatalf("server.orgs settings were not loaded: %+v", cfg.Orgs)
	}
}

func TestLoadParsesProcessOptionsWithoutReadingFiles(t *testing.T) {
	envConfigDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(envConfigDir, "server.yml"), []byte("not: [valid"), 0600); err != nil {
		t.Fatal(err)
	}
	envDataDir, envCacheDir, envBackupDir, envLogDir, envPIDFile, envDatabaseDir := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir(), filepath.Join(t.TempDir(), "env.pid"), t.TempDir()
	flagConfigDir, flagDataDir := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(flagConfigDir, "server.yml"), []byte("not: [valid"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONFIG_DIR", envConfigDir)
	t.Setenv("DATA_DIR", envDataDir)
	t.Setenv("CACHE_DIR", envCacheDir)
	t.Setenv("BACKUP_DIR", envBackupDir)
	t.Setenv("LOG_DIR", envLogDir)
	t.Setenv("PID_FILE", envPIDFile)
	t.Setenv("DATABASE_DIR", envDatabaseDir)
	t.Setenv("PORT", "8201")
	t.Setenv("LISTEN", "192.0.2.10")
	t.Setenv("DEBUG", "true")
	t.Setenv("I2P_ENABLED", "true")
	t.Setenv("NO_COLOR", "1")

	serverConfig, err := Load([]string{
		"--config", flagConfigDir, "--data", flagDataDir,
		"--port", "8202,8444", "--address", "198.51.100.10",
		"--debug=false", "--i2p=false", "--color", "yes",
		"--shell", "completions", "zsh",
	})
	if err != nil {
		t.Fatal(err)
	}
	if serverConfig.Paths.Config != flagConfigDir || serverConfig.Paths.Data != flagDataDir {
		t.Fatalf("CLI path overrides = %#v", serverConfig.Paths)
	}
	if serverConfig.Paths.Cache != envCacheDir || serverConfig.Paths.Backup != envBackupDir || serverConfig.Paths.Log != envLogDir || serverConfig.Paths.PID != envPIDFile || serverConfig.Paths.Database != envDatabaseDir {
		t.Fatalf("environment paths = %#v", serverConfig.Paths)
	}
	if serverConfig.CLI.ListenPort != "8202,8444" || serverConfig.CLI.ListenAddress != "198.51.100.10" {
		t.Fatalf("CLI listener overrides = %#v", serverConfig.CLI)
	}
	if serverConfig.CLI.Debug || !serverConfig.CLI.I2PSet || serverConfig.CLI.I2PEnabled || serverConfig.CLI.ColorMode != "yes" {
		t.Fatalf("explicit flags did not override environment: %#v", serverConfig.CLI)
	}
	if serverConfig.CLI.ShellCommand != "completions" || len(serverConfig.CLI.Args) != 1 || serverConfig.CLI.Args[0] != "zsh" {
		t.Fatalf("shell arguments = %#v", serverConfig.CLI)
	}
}

func TestLoadUsesRuntimeEnvironmentOverrides(t *testing.T) {
	t.Setenv("CONFIG_DIR", t.TempDir())
	t.Setenv("DATA_DIR", t.TempDir())
	t.Setenv("CACHE_DIR", t.TempDir())
	t.Setenv("BACKUP_DIR", t.TempDir())
	t.Setenv("LOG_DIR", t.TempDir())
	t.Setenv("PID_FILE", filepath.Join(t.TempDir(), "server.pid"))
	t.Setenv("DATABASE_DIR", t.TempDir())
	t.Setenv("PORT", "8301")
	t.Setenv("LISTEN", "203.0.113.5")
	t.Setenv("DEBUG", "true")
	t.Setenv("I2P_ENABLED", "true")
	t.Setenv("NO_COLOR", "1")

	serverConfig, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if serverConfig.CLI.ListenPort != "8301" || serverConfig.CLI.ListenAddress != "203.0.113.5" || !serverConfig.CLI.Debug || serverConfig.CLI.I2PEnabled || serverConfig.CLI.I2PSet || serverConfig.CLI.ColorMode != "no" {
		t.Fatalf("runtime environment was not applied: %#v", serverConfig.CLI)
	}
	if serverConfig.Paths.Config == "" || serverConfig.Paths.Data == "" || serverConfig.Paths.Cache == "" || serverConfig.Paths.Backup == "" || serverConfig.Paths.Log == "" || serverConfig.Paths.PID == "" || serverConfig.Paths.Database == "" {
		t.Fatalf("runtime paths are incomplete: %#v", serverConfig.Paths)
	}
}

func TestLoadDebugModeDefaultsAndExplicitOverrides(t *testing.T) {
	for _, tt := range []struct {
		name     string
		args     []string
		debugEnv string
		want     bool
		wantSet  bool
	}{
		{name: "mode defaults debug on", args: []string{"--mode", "debug"}, want: true},
		{name: "mode respects explicit false environment", args: []string{"--mode", "debug"}, debugEnv: "false", wantSet: true},
		{name: "mode respects explicit false flag", args: []string{"--mode", "debug", "--debug=false"}, debugEnv: "true", wantSet: true},
		{name: "empty environment is unset", args: []string{"--mode", "debug"}, debugEnv: "", want: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("DEBUG", tt.debugEnv)
			t.Setenv("MODE", "")
			cfg, err := Load(tt.args)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.CLI.Debug != tt.want || cfg.CLI.DebugSet != tt.wantSet {
				t.Fatalf("debug state = (%t, %t), want (%t, %t)", cfg.CLI.Debug, cfg.CLI.DebugSet, tt.want, tt.wantSet)
			}
		})
	}
}

// TestLoadCreatesDefaultConfigWhenMissing covers the happy path of LoadServerConfigFromDir()
// against a directory with no server.yml: it must write server.yml (never
// server.yaml), populate an encryption key, and return a config that passes
// validation.
func TestLoadCreatesDefaultConfigWhenMissing(t *testing.T) {
	dir := t.TempDir()

	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg == nil {
		t.Fatal("Load returned nil config with nil error")
	}

	// Config file must be named server.yml, never server.yaml.
	if _, err := os.Stat(filepath.Join(dir, "server.yml")); err != nil {
		t.Errorf("expected server.yml to be created: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "server.yaml")); err == nil {
		t.Error("server.yaml must never be created")
	}

	if cfg.Server.Security.EncryptionKey == "" {
		t.Error("expected encryption key to be generated on first run")
	}
	if cfg.Server.Security.EncryptionKeyVersion != 1 {
		t.Errorf("expected encryption_key_version 1, got %d", cfg.Server.Security.EncryptionKeyVersion)
	}
	serverData, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	secretData, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverData), cfg.Server.Security.EncryptionKey) || !strings.Contains(string(secretData), cfg.Server.Security.EncryptionKey) {
		t.Fatal("generated encryption key must be stored only in secrets.yml")
	}
	if cfg.Server.Mode != "production" {
		t.Errorf("expected default mode production, got %q", cfg.Server.Mode)
	}
	if cfg.Server.AdminPath != "administration" {
		t.Errorf("expected default admin_path administration, got %q", cfg.Server.AdminPath)
	}
}

func TestComplianceModeIsDerivedFromAnyEnabledStandard(t *testing.T) {
	if (ComplianceConfig{}).IsEnabled() {
		t.Fatal("compliance mode should be off when every standard is disabled")
	}
	standards := []ComplianceConfig{
		{GDPR: true}, {CCPA: true}, {HIPAA: true}, {SOC2: true}, {PCIDSS: true},
		{ISO27001: true}, {FedRAMP: true}, {LGPD: true}, {PIPEDA: true}, {APPI: true}, {PDPA: true},
	}
	for _, standard := range standards {
		if !standard.IsEnabled() {
			t.Errorf("compliance mode is off for enabled standard %+v", standard)
		}
	}
}

func TestEffectivePasswordPolicyEnforcesComplianceMinimums(t *testing.T) {
	base := PasswordPolicyConfig{MinLength: 14, RequireLowercase: true, MaxAgeDays: 120, HistoryCount: 20}
	got := EffectivePasswordPolicy(base, ComplianceConfig{HIPAA: true})
	if got.MinLength != 14 || !got.RequireUppercase || !got.RequireLowercase || !got.RequireNumber || !got.RequireSpecial || got.MaxAgeDays != 120 || got.HistoryCount != 20 {
		t.Fatalf("stricter password policy was not preserved: %+v", got)
	}
	got = EffectivePasswordPolicy(PasswordPolicyConfig{MinLength: 8}, ComplianceConfig{PCIDSS: true})
	if got.MinLength != 12 || !got.RequireUppercase || got.RequireLowercase || !got.RequireNumber || !got.RequireSpecial || got.MaxAgeDays != 90 || got.HistoryCount != 12 {
		t.Fatalf("compliance password minimums not applied: %+v", got)
	}
	got = EffectivePasswordPolicy(PasswordPolicyConfig{}, ComplianceConfig{GDPR: true})
	if got.MinLength != 8 || got.RequireUppercase || got.MaxAgeDays != 0 || got.HistoryCount != 0 {
		t.Fatalf("unrelated standard changed password policy: %+v", got)
	}
}

func TestValidateRestoreLimitsUsesDefaultsForInvalidValues(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Restore = RestoreConfig{MaxArchiveSize: "0GB", MaxExpandedSize: "not-a-size", MaxFiles: 0, MaxPathLength: -1}
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	want := RestoreConfig{MaxArchiveSize: "20GB", MaxExpandedSize: "50GB", MaxFiles: 1000000, MaxPathLength: 4096}
	if cfg.Server.Restore != want {
		t.Fatalf("restore config = %+v, want %+v", cfg.Server.Restore, want)
	}
}

func TestValidateRestoreLimitsPreservesValidValues(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Restore = RestoreConfig{MaxArchiveSize: "3MB", MaxExpandedSize: "4GB", MaxFiles: 42, MaxPathLength: 2048}
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	want := RestoreConfig{MaxArchiveSize: "3MB", MaxExpandedSize: "4GB", MaxFiles: 42, MaxPathLength: 2048}
	if cfg.Server.Restore != want {
		t.Fatalf("restore config = %+v, want %+v", cfg.Server.Restore, want)
	}
}

func TestAuditLogDefaultsAndExplicitEventOverrides(t *testing.T) {
	cfg := DefaultConfig()
	if !cfg.Logs.Audit.Enabled || cfg.Logs.Audit.Format != "json" || cfg.Logs.Audit.Keep != "none" || cfg.Logs.Audit.Events["authentication"] != true || cfg.Logs.Audit.Events["token_usage"] {
		t.Fatalf("audit defaults = %+v", cfg.Logs.Audit)
	}
	cfg.Logs.Audit.Events["authentication"] = false
	cfg.Logs.Audit.Events["unknown"] = true
	if err := Validate(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Logs.Audit.Events["authentication"] {
		t.Fatal("explicitly disabled authentication events were enabled")
	}
	if _, exists := cfg.Logs.Audit.Events["unknown"]; exists {
		t.Fatal("unknown audit event category was retained")
	}
}

func TestRootLogConfigurationLoadsCanonicalKeys(t *testing.T) {
	dir := t.TempDir()
	content := "log:\n  level: warn\n  audit:\n    file: custom-audit.log\n    type: json\n    group: audit-readers\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("LoadServerConfigFromDir: %v", err)
	}
	if cfg.Logs.Level != "warn" || cfg.Logs.Audit.Filename != "custom-audit.log" || cfg.Logs.Audit.Format != "json" || cfg.Logs.Audit.Group != "audit-readers" {
		t.Fatalf("root log configuration = %+v", cfg.Logs)
	}
}

func TestLogLevelConfigurationAndValidation(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Logs.Level != "" || cfg.Logs.Debug.Enabled {
		t.Fatalf("log defaults = level %q and debug.enabled %t, want empty level and disabled debug stream", cfg.Logs.Level, cfg.Logs.Debug.Enabled)
	}
	cfg.Logs.Level = " WARN "
	if err := Validate(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Logs.Level != "warn" {
		t.Fatalf("normalized log.level = %q, want warn", cfg.Logs.Level)
	}
	cfg.Logs.Level = "verbose"
	if err := Validate(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Logs.Level != "" {
		t.Fatalf("invalid log.level = %q, want mode-derived empty value", cfg.Logs.Level)
	}
}

func TestAuditLogInvalidRotationAndRetentionUseSafeDefaults(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Logs.Audit.Rotate = "weekly,0MB"
	cfg.Logs.Audit.Keep = "0d"
	if err := Validate(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Logs.Audit.Rotate != "daily" || cfg.Logs.Audit.Keep != "none" {
		t.Fatalf("invalid audit rotation/retention = %q/%q", cfg.Logs.Audit.Rotate, cfg.Logs.Audit.Keep)
	}
}

func TestAuditLogInvalidFilenameUsesDefault(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Logs.Audit.Filename = "../audit.log"
	if err := Validate(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Logs.Audit.Filename != "audit.log" {
		t.Fatalf("invalid log.audit.file = %q, want audit.log", cfg.Logs.Audit.Filename)
	}
}

func TestCLIBinaryDownloadConfigurationLoadsFromMaintenanceArea(t *testing.T) {
	dir := t.TempDir()
	dropIns := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropIns, 0700); err != nil {
		t.Fatal(err)
	}
	data := "cli:\n  binary_download:\n    dir: /srv/caslink/cli\n    require_auth: true\nserver:\n  restore:\n    max_archive_size: 3GB\n    max_files: 200\n"
	if err := os.WriteFile(filepath.Join(dropIns, "maintenance.yml"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Client.BinaryDownload.Dir != "/srv/caslink/cli" || !cfg.Client.BinaryDownload.RequireAuth {
		t.Fatalf("CLI binary download config = %+v", cfg.Client.BinaryDownload)
	}
	if cfg.Server.Restore.MaxArchiveSize != "3GB" || cfg.Server.Restore.MaxFiles != 200 {
		t.Fatalf("restore limits were not loaded from maintenance drop-in: %+v", cfg.Server.Restore)
	}
}

func TestIPBlockHistoryRetentionLoadsFromSecurityArea(t *testing.T) {
	dir := t.TempDir()
	areaDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(areaDir, 0700); err != nil {
		t.Fatal(err)
	}
	data := "security:\n  ip_block:\n    history_retention_days: 120\n"
	if err := os.WriteFile(filepath.Join(areaDir, "security.yml"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Server.Security.IPBlocks.HistoryRetentionDays; got != 120 {
		t.Fatalf("history retention = %d, want 120", got)
	}
}

func TestSaveStoresIPBlockHistoryRetentionInServerConfig(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.Server.Security.IPBlocks.HistoryRetentionDays = 120
	if err := Save(dir, cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}
	serverData, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(serverData), "history_retention_days: 120") {
		t.Fatal("server.yml does not contain the configured IP-block history retention")
	}
	if _, err := os.Stat(filepath.Join(dir, "server.d")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Save created server.d instead of writing the effective setting to server.yml: %v", err)
	}
	loaded, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded.Server.Security.IPBlocks.HistoryRetentionDays; got != 120 {
		t.Fatalf("loaded history retention = %d, want 120", got)
	}
}

func TestLoadMigratesLegacyNestedAdminPath(t *testing.T) {
	dir := t.TempDir()
	legacy := "server:\n  admin:\n    email: owner@legacy.invalid\n    path: team-control\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.AdminPath != "team-control" {
		t.Fatalf("admin_path = %q, want team-control", cfg.Server.AdminPath)
	}
	if cfg.Server.Contact.Admin.Email != "owner@legacy.invalid" {
		t.Fatalf("contact.admin.email = %q, want owner@legacy.invalid", cfg.Server.Contact.Admin.Email)
	}
	data, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	serialized := string(data)
	if !strings.Contains(serialized, "admin_path: team-control") {
		t.Errorf("migrated config missing canonical admin_path: %s", serialized)
	}
	if strings.Contains(serialized, "\n    path: team-control") {
		t.Errorf("migrated config still contains nested admin path: %s", serialized)
	}
	if strings.Contains(serialized, "\n  admin:\n    email: owner@legacy.invalid") {
		t.Errorf("migrated config still contains legacy admin email: %s", serialized)
	}
	backup, err := os.ReadFile(filepath.Join(dir, "server.yml.bak"))
	if err != nil {
		t.Fatalf("read migration backup: %v", err)
	}
	if string(backup) != legacy {
		t.Errorf("migration backup = %q, want original bytes %q", backup, legacy)
	}
}

func TestLoadLegacyBrandingKeysRespectCanonicalBrandingDropIn(t *testing.T) {
	dir := t.TempDir()
	legacy := "server:\n  branding:\n    logo_url: https://legacy.invalid/logo.svg\n    favicon_url: https://legacy.invalid/favicon.ico\n    default_theme: light\n    primary_color: '#123456'\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	areaDir := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(areaDir, 0700); err != nil {
		t.Fatal(err)
	}
	canonical := "web:\n  ui:\n    theme: dark\n    accent: '#abcdef'\n"
	if err := os.WriteFile(filepath.Join(areaDir, "branding.yml"), []byte(canonical), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("LoadServerConfigFromDir: %v", err)
	}
	if cfg.Server.Branding.LogoURL != "https://legacy.invalid/logo.svg" || cfg.Server.Branding.FaviconURL != "https://legacy.invalid/favicon.ico" {
		t.Fatalf("legacy logo/favicons were not retained: %#v", cfg.Server.Branding)
	}
	if cfg.Web.UI.Theme != "dark" || cfg.Web.UI.Accent != "#abcdef" {
		t.Fatalf("canonical theme settings did not win: %#v", cfg.Web.UI)
	}
}

// TestLoadTwiceIsIdempotent verifies loading the same directory twice
// produces configs with the same persisted encryption key (i.e. the second
// Load reads the file written by the first, rather than regenerating it).
func TestLoadTwiceIsIdempotent(t *testing.T) {
	dir := t.TempDir()

	first, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("first Load: %v", err)
	}
	second, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("second Load: %v", err)
	}

	if first.Server.Security.EncryptionKey != second.Server.Security.EncryptionKey {
		t.Error("expected encryption key to persist across repeated Load calls")
	}
	if first.Server.Branding.Title != second.Server.Branding.Title {
		t.Error("expected identical branding across repeated Load calls")
	}
}

// TestSaveLoadRoundTrip covers Save() writing a customized config and LoadServerConfigFromDir()
// reading it back with the same values (round-trip idempotency).
func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()

	cfg := DefaultConfig()
	cfg.Server.FQDN = "example.test"
	cfg.Server.Port = 8443
	cfg.Server.Branding.Title = "My Caslink"
	if err := ensureEncryptionKey(cfg); err != nil {
		t.Fatalf("ensureEncryptionKey: %v", err)
	}

	if err := Save(dir, cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatalf("read saved config: %v", err)
	}
	if strings.Contains(string(data), "body: null") {
		t.Fatal("empty operator page content must be omitted instead of serialized as a reset")
	}

	loaded, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if loaded.Server.FQDN != "example.test" {
		t.Errorf("FQDN = %q, want %q", loaded.Server.FQDN, "example.test")
	}
	if loaded.Server.Port != 8443 {
		t.Errorf("Port = %d, want %d", loaded.Server.Port, 8443)
	}
	if loaded.Server.Branding.Title != "My Caslink" {
		t.Errorf("Branding.Title = %q, want %q", loaded.Server.Branding.Title, "My Caslink")
	}
	if loaded.Server.Security.EncryptionKey != cfg.Server.Security.EncryptionKey {
		t.Error("expected encryption key to round-trip unchanged")
	}
}

// TestSaveCreatesParentDirectory covers Save() being called against a
// directory tree that does not yet exist.
func TestSaveCreatesParentDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "config", "dir")

	cfg := DefaultConfig()
	if err := Save(dir, cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "server.yml")); err != nil {
		t.Errorf("expected server.yml under created directory: %v", err)
	}
}

// TestSaveFilePerms ensures server.yml is written with restrictive
// permissions (0600) since it can contain SMTP passwords and DB credentials.
func TestSaveFilePerms(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	if err := Save(dir, cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatalf("stat server.yml: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Errorf("server.yml perms = %o, want %o", perm, 0600)
	}
}

// TestLoadMalformedYAMLUsesDefaults covers the non-fatal malformed-file policy.
func TestLoadMalformedYAMLUsesDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  port: [this is not valid: yaml"), 0600); err != nil {
		t.Fatalf("write malformed yaml: %v", err)
	}

	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("Load should keep serving with defaults after malformed YAML: %v", err)
	}
	if cfg.Server.Port != DefaultConfig().Server.Port {
		t.Fatalf("Port = %d, want default %d", cfg.Server.Port, DefaultConfig().Server.Port)
	}
}

func TestLoadMergesDropInsInFilenameOrderAndEnforcesPermissions(t *testing.T) {
	dir := t.TempDir()
	dropDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server:\n  port: 7000\n  fqdn: server.invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	first := filepath.Join(dropDir, "10-first.yml")
	second := filepath.Join(dropDir, "20-second.yaml")
	if err := os.WriteFile(first, []byte("server:\n  port: 8000\n  mode: development\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(second, []byte("server:\n  port: 9000\n  fqdn: dropin.invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropDir, ".hidden.yml"), []byte("server:\n  port: 9999\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropDir, "ignored.bak"), []byte("server:\n  port: 9998\n"), 0600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Port != 9000 || cfg.Server.Mode != "development" || cfg.Server.FQDN != "dropin.invalid" {
		t.Fatalf("merged config = port %d, mode %q, fqdn %q", cfg.Server.Port, cfg.Server.Mode, cfg.Server.FQDN)
	}
	if info, err := os.Stat(dropDir); err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("server.d mode = %v, err=%v; want 0700", info, err)
	}
	if info, err := os.Stat(first); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("drop-in mode = %v, err=%v; want 0600", info, err)
	}
}

func TestLoadMigratesLegacyYAMLDropInDirectory(t *testing.T) {
	dir := t.TempDir()
	legacyDir := filepath.Join(dir, "yaml.d")
	if err := os.Mkdir(legacyDir, 0700); err != nil {
		t.Fatal(err)
	}
	legacyFile := filepath.Join(legacyDir, "10-legacy.yml")
	if err := os.WriteFile(legacyFile, []byte("server:\n  port: 8123\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("load migrated configuration: %v", err)
	}
	if cfg.Server.Port != 8123 {
		t.Fatalf("migrated server.port = %d, want 8123", cfg.Server.Port)
	}
	if _, err := os.Stat(filepath.Join(dir, "server.d", "10-legacy.yml")); err != nil {
		t.Fatalf("legacy drop-in was not renamed: %v", err)
	}
	if _, err := os.Stat(legacyDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy directory still exists after rename: %v", err)
	}
}

func TestLoadPrefersServerDropInsWhenBothDirectoriesExist(t *testing.T) {
	dir := t.TempDir()
	for path, contents := range map[string]string{
		"yaml.d/10-legacy.yml":    "server:\n  port: 8123\n",
		"server.d/10-current.yml": "server:\n  port: 8234\n",
	} {
		fullPath := filepath.Join(dir, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(fullPath), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fullPath, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("load configuration: %v", err)
	}
	if cfg.Server.Port != 8234 {
		t.Fatalf("server.port = %d, want value from server.d", cfg.Server.Port)
	}
	if _, err := os.Stat(filepath.Join(dir, "yaml.d", "10-legacy.yml")); err != nil {
		t.Fatalf("ignored legacy drop-in was changed: %v", err)
	}
}

func TestLoadAppliesClusterDropInAfterAllHandWrittenFiles(t *testing.T) {
	dir := t.TempDir()
	for name, value := range map[string]string{"zz-local.yml": "8000", "cluster.yml": "9000"} {
		path := filepath.Join(dir, "server.d", name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("server:\n  port: "+value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("load configuration: %v", err)
	}
	if cfg.Server.Port != 9000 {
		t.Fatalf("server.port = %d, want cluster override 9000", cfg.Server.Port)
	}
}

func TestLoadDropInNullAndDuplicateKeysResetOnlyInvalidKey(t *testing.T) {
	tests := []struct {
		name string
		yaml string
	}{
		{name: "null", yaml: "server:\n  port: null\n  fqdn: null.invalid\n"},
		{name: "duplicate", yaml: "server:\n  port: 8000\n  port: 8001\n  fqdn: duplicate.invalid\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			dropDir := filepath.Join(dir, "server.d")
			if err := os.Mkdir(dropDir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server:\n  port: 7000\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dropDir, "10-invalid.yml"), []byte(tt.yaml), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadServerConfigFromDir(dir)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.Server.Port != DefaultConfig().Server.Port {
				t.Fatalf("invalid port = %d, want default %d", cfg.Server.Port, DefaultConfig().Server.Port)
			}
			if tt.name == "duplicate" && cfg.Server.FQDN != "duplicate.invalid" {
				t.Fatalf("unrelated key was not merged: fqdn=%q", cfg.Server.FQDN)
			}
		})
	}
}

func TestParseConfigFileRejectsRecursiveYAMLAlias(t *testing.T) {
	_, _, err := parseConfigFile([]byte("server: &loop\n  nested: *loop\n"))
	if err == nil || !strings.Contains(err.Error(), "recursive YAML aliases") {
		t.Fatalf("parseConfigFile() error = %v, want recursive YAML alias error", err)
	}
}

func TestLoadDropInWrongTypeResetsOnlyInvalidKey(t *testing.T) {
	dir := t.TempDir()
	dropDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server:\n  port: 7000\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropDir, "10-invalid.yml"), []byte("server:\n  port: not-a-number\n  fqdn: typed.invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Port != DefaultConfig().Server.Port || cfg.Server.FQDN != "typed.invalid" {
		t.Fatalf("invalid-key fallback failed: port=%d fqdn=%q", cfg.Server.Port, cfg.Server.FQDN)
	}
}

func TestLoadSecretsMergeNamedProvidersByName(t *testing.T) {
	dir := t.TempDir()
	serverYAML := "server:\n  auth:\n    oidc:\n      enabled: true\n      providers:\n        - name: corporate\n          issuer: https://idp.example.test\n          client_id: caslink\n"
	secretsYAML := "server:\n  auth:\n    oidc:\n      providers:\n        - name: corporate\n          client_secret: protected-value\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(serverYAML), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte(secretsYAML), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	providers := cfg.Server.Auth.OIDC.Providers
	if len(providers) != 1 || providers[0].Name != "corporate" || providers[0].ClientID != "caslink" || providers[0].ClientSecret != "protected-value" {
		t.Fatalf("merged OIDC providers = %+v", providers)
	}
}

func TestMergeSAMLSecretProviderKeyByName(t *testing.T) {
	base := map[string]any{
		"server": map[string]any{
			"auth": map[string]any{
				"saml": map[string]any{
					"providers": []any{map[string]any{"name": "corporate", "idp_metadata_url": "https://idp.example.test/metadata"}},
				},
			},
		},
	}
	for _, inputKey := range []string{"sp_private_key_pem", "sp_private_key"} {
		t.Run(inputKey, func(t *testing.T) {
			secrets := map[string]any{
				"server": map[string]any{
					"auth": map[string]any{
						"saml": map[string]any{
							"providers": []any{map[string]any{"name": "corporate", inputKey: "enc:v1:encrypted"}},
						},
					},
				},
			}
			merged := mergeConfigValue(base, secrets, "").(map[string]any)
			data, err := yaml.Marshal(merged)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(data), "sp_private_key_pem: enc:v1:encrypted") || strings.Contains(string(data), "sp_private_key:") {
				t.Fatalf("merged SAML secret did not use the canonical key: %s", data)
			}
			var cfg ServerConfig
			if err := yaml.Unmarshal(data, &cfg); err != nil {
				t.Fatal(err)
			}
			providers := cfg.Server.Auth.SAML.Providers
			if len(providers) != 1 || providers[0].Name != "corporate" || providers[0].SPPrivateKey != "enc:v1:encrypted" {
				t.Fatalf("merged SAML providers = %+v", providers)
			}
		})
	}
}

func TestLoadDropInPreservesLastGoodCopyWhenFileBecomesMalformed(t *testing.T) {
	dir := t.TempDir()
	dropDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropDir, 0700); err != nil {
		t.Fatal(err)
	}
	serverPath := filepath.Join(dir, "server.yml")
	dropPath := filepath.Join(dropDir, "10-overrides.yml")
	if err := os.WriteFile(serverPath, []byte("server:\n  port: 7000\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropPath, []byte("server:\n  port: 8000\n"), 0600); err != nil {
		t.Fatal(err)
	}
	first, err := LoadServerConfigFromDir(dir)
	if err != nil || first.Server.Port != 8000 {
		t.Fatalf("first Load: port=%d err=%v", first.Server.Port, err)
	}
	if err := os.WriteFile(serverPath, []byte("server:\n  port: 7100\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropPath, []byte("server:\n  port: [broken"), 0600); err != nil {
		t.Fatal(err)
	}
	second, err := LoadServerConfigFromDir(dir)
	if err != nil || second.Server.Port != 8000 {
		t.Fatalf("second Load: port=%d err=%v, want last-good 8000", second.Server.Port, err)
	}
}

func TestTorStartupTimeoutDefaultsAndValidation(t *testing.T) {
	if got := DefaultConfig().Server.Tor.StartupTimeout; got != 60 {
		t.Fatalf("default startup_timeout = %d, want 60", got)
	}
	for _, value := range []int{9, 301} {
		cfg := DefaultConfig()
		cfg.Server.Tor.StartupTimeout = value
		if err := Validate(cfg); err != nil {
			t.Fatalf("Validate(%d): %v", value, err)
		}
		if cfg.Server.Tor.StartupTimeout != 60 {
			t.Fatalf("startup_timeout %d normalized to %d, want 60", value, cfg.Server.Tor.StartupTimeout)
		}
	}
	for _, value := range []int{10, 300} {
		cfg := DefaultConfig()
		cfg.Server.Tor.StartupTimeout = value
		if err := Validate(cfg); err != nil {
			t.Fatalf("Validate(%d): %v", value, err)
		}
		if cfg.Server.Tor.StartupTimeout != value {
			t.Fatalf("startup_timeout %d changed to %d", value, cfg.Server.Tor.StartupTimeout)
		}
	}
}

// TestLoadMissingFieldsUseDefaults covers a server.yml with only a subset
// of fields present: unset fields retain the built-in defaults before
// validation, including fields the validator does not otherwise inspect.
func TestLoadMissingFieldsUseDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	minimal := "server:\n  fqdn: partial.invalid\n"
	if err := os.WriteFile(path, []byte(minimal), 0600); err != nil {
		t.Fatalf("write minimal yaml: %v", err)
	}

	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.FQDN != "partial.invalid" {
		t.Errorf("FQDN = %q, want %q", cfg.Server.FQDN, "partial.invalid")
	}
	// Mode was omitted, so the built-in default remains production.
	if cfg.Server.Mode != "production" {
		t.Errorf("Mode = %q, want %q (defaulted by Validate)", cfg.Server.Mode, "production")
	}
	// Database driver omitted, so the built-in default remains sqlite.
	if cfg.Server.Database.Driver != "sqlite" {
		t.Errorf("Database.Driver = %q, want %q (defaulted by Validate)", cfg.Server.Database.Driver, "sqlite")
	}
	// An encryption key must still be generated and persisted for an
	// upgrade-path config that predates the field.
	if cfg.Server.Security.EncryptionKey == "" {
		t.Error("expected encryption key to be generated for a config missing it")
	}
}

func TestLoadClearSiteDataSettingsPreservesExplicitFalse(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	data := "web:\n  headers:\n    clear_site_data_on_logout: false\n    clear_site_data_on_account_delete: false\n    clear_site_data_on_consent_withdrawal: false\n    clear_site_data_execution_contexts: true\n"
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.Web.Headers.ClearSiteDataOnLogout || cfg.Web.Headers.ClearSiteDataOnAccountDelete || cfg.Web.Headers.ClearSiteDataOnConsentWithdrawal || !cfg.Web.Headers.ClearSiteDataExecutionContexts {
		t.Fatalf("loaded Clear-Site-Data policy = %+v", cfg.Web.Headers)
	}
}

func TestFirstRunPreservesExistingSecretsEncryptionKey(t *testing.T) {
	dir := t.TempDir()
	stored := DefaultConfig()
	if err := ensureEncryptionKey(stored); err != nil {
		t.Fatalf("ensureEncryptionKey: %v", err)
	}
	stored.Server.Security.EncryptionKeyVersion = 7
	if err := SetSecretConfigValues(dir, map[string]any{
		"security.encryption_key":         stored.Server.Security.EncryptionKey,
		"security.encryption_key_version": stored.Server.Security.EncryptionKeyVersion,
	}); err != nil {
		t.Fatalf("save existing key: %v", err)
	}
	if err := SetSecretValue(dir, "cluster.operator_token", "keep-this-secret"); err != nil {
		t.Fatalf("save unrelated secret: %v", err)
	}

	loaded, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("LoadServerConfigFromDir: %v", err)
	}
	if loaded.Server.Security.EncryptionKey != stored.Server.Security.EncryptionKey {
		t.Fatal("first-run config replaced the existing encryption key")
	}
	if loaded.Server.Security.EncryptionKeyVersion != 7 {
		t.Fatalf("EncryptionKeyVersion = %d, want 7", loaded.Server.Security.EncryptionKeyVersion)
	}
	secret, exists, err := GetSecretValue(dir, "cluster.operator_token")
	if err != nil || !exists || secret != "keep-this-secret" {
		t.Fatalf("unrelated secret = (%q, %t, %v), want preserved secret", secret, exists, err)
	}
}

// TestLoadPreservesExistingEncryptionKey ensures LoadServerConfigFromDir() does not regenerate
// (and thus invalidate any data encrypted with) an already-present
// encryption key.
func TestLoadPreservesExistingEncryptionKey(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	if err := ensureEncryptionKey(cfg); err != nil {
		t.Fatalf("ensureEncryptionKey: %v", err)
	}
	original := cfg.Server.Security.EncryptionKey
	cfg.Server.Security.EncryptionKeyVersion = 3
	if err := Save(dir, cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}

	loaded, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Server.Security.EncryptionKey != original {
		t.Error("expected existing encryption key to be preserved, not regenerated")
	}
	if loaded.Server.Security.EncryptionKeyVersion != 3 {
		t.Errorf("EncryptionKeyVersion = %d, want 3 (must not be reset)", loaded.Server.Security.EncryptionKeyVersion)
	}
}

// TestDefaultConfigPassesValidate ensures DefaultConfig() never itself
// requires any correction from Validate() -- if this ever fails, either
// DefaultConfig or Validate drifted out of sync.
func TestDefaultConfigPassesValidate(t *testing.T) {
	cfg := DefaultConfig()
	if !cfg.Web.Headers.ClearSiteDataOnLogout || !cfg.Web.Headers.ClearSiteDataOnAccountDelete || !cfg.Web.Headers.ClearSiteDataOnConsentWithdrawal || cfg.Web.Headers.ClearSiteDataExecutionContexts {
		t.Fatalf("Clear-Site-Data defaults = %+v, want three response switches enabled and execution contexts disabled", cfg.Web.Headers)
	}
	if cfg.Server.Security.Tokens != (TokenPolicyConfig{DefaultExpiry: "0", MaxExpiry: "365d", RotationReminder: "90d"}) {
		t.Fatalf("token policy defaults = %+v", cfg.Server.Security.Tokens)
	}
	if cfg.Server.Security.IPBlocks.HistoryRetentionDays != 90 {
		t.Fatalf("IP block history retention default = %d, want 90", cfg.Server.Security.IPBlocks.HistoryRetentionDays)
	}
	if !cfg.Web.Headers.HonorSecGPC || cfg.Web.Headers.HonorDNT {
		t.Fatalf("privacy signal defaults = GPC:%t DNT:%t, want true/false", cfg.Web.Headers.HonorSecGPC, cfg.Web.Headers.HonorDNT)
	}
	before, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal default config: %v", err)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	after, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal validated config: %v", err)
	}
	if string(before) != string(after) {
		t.Error("Validate() mutated a fresh DefaultConfig() -- defaults and validation are out of sync")
	}
}

func TestValidateIPBlockHistoryRetentionRange(t *testing.T) {
	for _, test := range []struct {
		name string
		set  int
		want int
	}{
		{name: "minimum", set: 1, want: 1},
		{name: "maximum", set: 3650, want: 3650},
		{name: "below range", set: 0, want: 90},
		{name: "above range", set: 3651, want: 90},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Server.Security.IPBlocks.HistoryRetentionDays = test.set
			if err := Validate(cfg); err != nil {
				t.Fatalf("Validate: %v", err)
			}
			if got := cfg.Server.Security.IPBlocks.HistoryRetentionDays; got != test.want {
				t.Fatalf("history retention = %d, want %d", got, test.want)
			}
		})
	}
}

func TestParseTokenPolicyDuration(t *testing.T) {
	for _, test := range []struct {
		value     string
		allowZero bool
		want      time.Duration
		bad       bool
	}{
		{value: "0", allowZero: true},
		{value: "365d", want: 365 * 24 * time.Hour},
		{value: "90d", want: 90 * 24 * time.Hour},
		{value: "0", bad: true},
		{value: "invalid", bad: true},
	} {
		got, err := ParseTokenPolicyDuration(test.value, test.allowZero)
		if (err != nil) != test.bad || (!test.bad && got != test.want) {
			t.Fatalf("ParseTokenPolicyDuration(%q, %t) = %s, %v; want %s, bad=%t", test.value, test.allowZero, got, err, test.want, test.bad)
		}
	}
}

func TestValidateTokenPolicyNormalizesInvalidValues(t *testing.T) {
	policy := TokenPolicyConfig{DefaultExpiry: "invalid", MaxExpiry: "0", RotationReminder: "bad"}
	validateTokenPolicy(&policy)
	if policy != (TokenPolicyConfig{DefaultExpiry: "0", MaxExpiry: "365d", RotationReminder: "90d"}) {
		t.Fatalf("invalid policy normalized to %+v", policy)
	}

	policy = TokenPolicyConfig{DefaultExpiry: "400d", MaxExpiry: "365d", RotationReminder: "30d"}
	validateTokenPolicy(&policy)
	if policy.DefaultExpiry != "0" {
		t.Fatalf("default expiry beyond maximum = %q, want 0", policy.DefaultExpiry)
	}
}

func TestRegularUserRolesUseServerUsersConfig(t *testing.T) {
	var cfg ServerConfig
	if err := yaml.Unmarshal([]byte(`server:
  users:
    enabled: true
    roles:
      available: [admin, content-editor]
      default: content-editor
      permissions:
        admin: [read, write, delete, moderate]
        content-editor: [read, write]
`), &cfg); err != nil {
		t.Fatalf("unmarshal server.users roles: %v", err)
	}
	if !cfg.Server.Users.Enabled || cfg.Server.Users.Roles.Default != "content-editor" {
		t.Fatalf("server.users config not loaded: %+v", cfg.Server.Users)
	}
	if got := cfg.Server.Users.Roles.Permissions["content-editor"]; len(got) != 2 || got[0] != "read" || got[1] != "write" {
		t.Fatalf("content-editor permissions = %v", got)
	}
}

// TestValidateSubstitutesDefaultsOnInvalidValues is the core table-driven
// coverage of Validate()'s "warn and replace with default, never fail"
// contract for every field it polices.
func TestValidateSubstitutesDefaultsOnInvalidValues(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*ServerConfig)
		check   func(*ServerConfig) bool
		explain string
	}{
		{
			name:    "unknown mode falls back to production",
			mutate:  func(c *ServerConfig) { c.Server.Mode = "banana" },
			check:   func(c *ServerConfig) bool { return c.Server.Mode == "production" },
			explain: "Mode should default to production",
		},
		{
			name:    "debug mode is valid",
			mutate:  func(c *ServerConfig) { c.Server.Mode = "debug" },
			check:   func(c *ServerConfig) bool { return c.Server.Mode == "debug" },
			explain: "Mode should preserve explicit debug mode",
		},
		{
			name:    "unknown database driver falls back to sqlite",
			mutate:  func(c *ServerConfig) { c.Server.Database.Driver = "banana" },
			check:   func(c *ServerConfig) bool { return c.Server.Database.Driver == "sqlite" },
			explain: "Database.Driver should default to sqlite",
		},
		{
			name:    "notification retention outside the allowed range resets to 30 days",
			mutate:  func(c *ServerConfig) { c.Server.Notifications.RetentionDays = 3651 },
			check:   func(c *ServerConfig) bool { return c.Server.Notifications.RetentionDays == 30 },
			explain: "notification retention must default to 30 days outside 1-3650",
		},
		{
			name:    "negative port resets to 0 (auto-select)",
			mutate:  func(c *ServerConfig) { c.Server.Port = -1 },
			check:   func(c *ServerConfig) bool { return c.Server.Port == 0 },
			explain: "Port should reset to 0",
		},
		{
			name:    "port above 65535 resets to 0",
			mutate:  func(c *ServerConfig) { c.Server.Port = 70000 },
			check:   func(c *ServerConfig) bool { return c.Server.Port == 0 },
			explain: "Port should reset to 0",
		},
		{
			name:   "invalid read rate resets to documented class defaults",
			mutate: func(c *ServerConfig) { c.RateLimit.Read.Requests = 0 },
			check: func(c *ServerConfig) bool {
				return c.RateLimit.Read == (RateLimitClass{Requests: 120, Window: 60})
			},
			explain: "rate_limit.read should reset to 120 requests per 60 seconds",
		},
		{
			name:    "rate limit window above documented maximum resets to class defaults",
			mutate:  func(c *ServerConfig) { c.RateLimit.Read.Window = MaxRateLimitWindow + 1 },
			check:   func(c *ServerConfig) bool { return c.RateLimit.Read.Window == 60 },
			explain: "rate_limit.read.window must not exceed 86400 seconds",
		},
		{
			name:    "empty session timeout resets to 24h",
			mutate:  func(c *ServerConfig) { c.Server.Session.Timeout = "" },
			check:   func(c *ServerConfig) bool { return c.Server.Session.Timeout == "24h" },
			explain: "Session.Timeout should reset to 24h",
		},
		{
			name:    "empty admin path resets to documented default",
			mutate:  func(c *ServerConfig) { c.Server.AdminPath = ""; c.Server.Admin.Path = "" },
			check:   func(c *ServerConfig) bool { return c.Server.AdminPath == "administration" },
			explain: "Admin.Path should reset to administration",
		},
		{
			name:    "reserved admin path resets to documented default",
			mutate:  func(c *ServerConfig) { c.Server.AdminPath = "preferences" },
			check:   func(c *ServerConfig) bool { return c.Server.AdminPath == "administration" },
			explain: "reserved Admin.Path should reset to administration",
		},
		{
			name:    "invalid admin path resets to documented default",
			mutate:  func(c *ServerConfig) { c.Server.AdminPath = "-bad-path" },
			check:   func(c *ServerConfig) bool { return c.Server.AdminPath == "administration" },
			explain: "invalid Admin.Path should reset to administration",
		},
		{
			name:    "unknown same_site resets to lax",
			mutate:  func(c *ServerConfig) { c.Server.Session.SameSite = "banana" },
			check:   func(c *ServerConfig) bool { return c.Server.Session.SameSite == "strict" },
			explain: "Session.SameSite should reset to strict",
		},
		{
			name:    "unknown secure resets to auto",
			mutate:  func(c *ServerConfig) { c.Server.Session.Secure = "banana" },
			check:   func(c *ServerConfig) bool { return c.Server.Session.Secure == "auto" },
			explain: "Session.Secure should reset to auto",
		},
		{
			name:    "unknown ssl min_version resets to TLS1.2",
			mutate:  func(c *ServerConfig) { c.Server.SSL.MinVersion = "SSLv3" },
			check:   func(c *ServerConfig) bool { return c.Server.SSL.MinVersion == "TLS1.2" },
			explain: "SSL.MinVersion should reset to TLS1.2",
		},
		{
			name: "invalid smtp port with host set resets to 587",
			mutate: func(c *ServerConfig) {
				c.Server.Notifications.Email.SMTP.Host = "smtp.example.test"
				c.Server.Notifications.Email.SMTP.Port = 0
			},
			check:   func(c *ServerConfig) bool { return c.Server.Notifications.Email.SMTP.Port == 587 },
			explain: "SMTP.Port should reset to 587",
		},
		{
			name: "smtp port out of range resets to 587",
			mutate: func(c *ServerConfig) {
				c.Server.Notifications.Email.SMTP.Host = "smtp.example.test"
				c.Server.Notifications.Email.SMTP.Port = 70000
			},
			check:   func(c *ServerConfig) bool { return c.Server.Notifications.Email.SMTP.Port == 587 },
			explain: "SMTP.Port should reset to 587",
		},
		{
			name:    "min_random_length below 3 resets to 6",
			mutate:  func(c *ServerConfig) { c.Caslink.URL.MinRandomLength = 1 },
			check:   func(c *ServerConfig) bool { return c.Caslink.URL.MinRandomLength == 6 },
			explain: "URL.MinRandomLength should reset to 6",
		},
		{
			name: "max_custom_length below min_random_length resets to 50",
			mutate: func(c *ServerConfig) {
				c.Caslink.URL.MinRandomLength = 10
				c.Caslink.URL.MaxCustomLength = 5
			},
			check:   func(c *ServerConfig) bool { return c.Caslink.URL.MaxCustomLength == 50 },
			explain: "URL.MaxCustomLength should reset to 50",
		},
		{
			name:    "zero retention days resets to 365",
			mutate:  func(c *ServerConfig) { c.Caslink.Analytics.RetentionDays = 0 },
			check:   func(c *ServerConfig) bool { return c.Caslink.Analytics.RetentionDays == 365 },
			explain: "Analytics.RetentionDays should reset to 365",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			tt.mutate(cfg)
			if err := Validate(cfg); err != nil {
				t.Fatalf("Validate returned error (must never fail startup): %v", err)
			}
			if !tt.check(cfg) {
				t.Errorf("%s", tt.explain)
			}
		})
	}
}

// TestValidateNeverErrors documents that Validate always substitutes
// defaults rather than returning an error, even when nearly every field is
// simultaneously invalid.
func TestValidateNeverErrors(t *testing.T) {
	cfg := &ServerConfig{}
	cfg.Server.Port = -100
	cfg.Server.Mode = "nonsense"
	cfg.RateLimit.Read.Requests = 0
	cfg.Caslink.Analytics.RetentionDays = -1 // negative is treated as "unlimited", not invalid
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate must never return an error, got: %v", err)
	}
}

// TestValidateNegativeRetentionDaysMeansUnlimited covers the documented
// -1-is-unlimited boundary distinct from the 0-is-invalid case.
func TestValidateNegativeRetentionDaysMeansUnlimited(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Caslink.Analytics.RetentionDays = -1
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if cfg.Caslink.Analytics.RetentionDays != -1 {
		t.Errorf("RetentionDays = %d, want -1 preserved as unlimited", cfg.Caslink.Analytics.RetentionDays)
	}
}

// TestValidateValidSameSiteValuesAccepted ensures the three legal
// same_site values (plus empty) pass through unchanged rather than being
// clobbered by the fallback branch.
func TestValidateValidSameSiteValuesAccepted(t *testing.T) {
	for _, v := range []string{"strict", "lax", "none"} {
		cfg := DefaultConfig()
		cfg.Server.Session.SameSite = v
		if err := Validate(cfg); err != nil {
			t.Fatalf("Validate: %v", err)
		}
		if cfg.Server.Session.SameSite != v {
			t.Errorf("SameSite = %q, want unchanged %q", cfg.Server.Session.SameSite, v)
		}
	}
}

// TestValidateSMTPPortIgnoredWhenHostEmpty ensures an invalid SMTP port is
// left untouched when no host is configured (email unconfigured entirely).
func TestValidateSMTPPortIgnoredWhenHostEmpty(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Notifications.Email.SMTP.Host = ""
	cfg.Server.Notifications.Email.SMTP.Port = -1
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if cfg.Server.Notifications.Email.SMTP.Port != -1 {
		t.Errorf("SMTP.Port = %d, want untouched -1 when host is empty", cfg.Server.Notifications.Email.SMTP.Port)
	}
}

func TestApplyEnvOverridesUsesOnlySupportedRuntimeVariables(t *testing.T) {
	t.Setenv("DOMAIN", "")
	t.Setenv("CASLINK_I2P_ENABLED", "true")
	t.Setenv("CASLINK_DOMAIN", "prefixed.example.test")
	t.Setenv("DATABASE_HOST", "unsupported-db")
	t.Setenv("CACHE_HOST", "unsupported-cache")
	t.Setenv("CASLINK_PORT", "9443")
	t.Setenv("PORT", "9444")
	t.Setenv("LISTEN", "127.0.0.1")
	cfg := DefaultConfig()
	cfg.Server.I2P.Enabled = false
	cfg.Server.Database.Host = "saved-db"
	cfg.Server.Cache.Host = "saved-cache"
	applyEnvOverrides(cfg)
	if cfg.Server.Port != 9444 || cfg.Server.Address != "127.0.0.1" {
		t.Fatalf("runtime listener overrides not applied: port=%d address=%q", cfg.Server.Port, cfg.Server.Address)
	}
	if cfg.Server.I2P.Enabled || len(cfg.Server.Domains) != 0 {
		t.Fatal("unsupported prefixed variables affected config")
	}
	if cfg.Server.Database.Host != "saved-db" || cfg.Server.Cache.Host != "saved-cache" {
		t.Fatal("unsupported split connection variables affected config")
	}
}

func TestFirstRunEnvironmentIsPersistedAndCannotOverrideLater(t *testing.T) {
	dir := t.TempDir()
	databaseURL := "postgres://account:" + testStringFromBytes(0x73, 0x65, 0x63, 0x72, 0x65, 0x74) + "@db.example.test/app"
	laterDatabaseURL := "postgres://other:" + testStringFromBytes(0x63, 0x68, 0x61, 0x6e, 0x67, 0x65, 0x64) + "@other.example.test/db"
	t.Setenv("APPLICATION_NAME", "First title")
	t.Setenv("APPLICATION_TAGLINE", "First tagline")
	t.Setenv("DATABASE_URL", databaseURL)
	t.Setenv("CACHE_URL", "redis://cache.example.test/0")
	t.Setenv("I2P_ENABLED", "true")
	first, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if first.Server.Branding.Title != "First title" || first.Server.Branding.Tagline != "First tagline" {
		t.Fatalf("branding not seeded: %#v", first.Server.Branding)
	}
	if !first.Server.I2P.Enabled {
		t.Fatal("first-run I2P_ENABLED was not seeded")
	}
	serverYAML, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil || !strings.Contains(string(serverYAML), "title: First title") || !strings.Contains(string(serverYAML), "tagline: First tagline") {
		t.Fatalf("first-run branding was not saved in server.yml: err=%v content=%s", err, serverYAML)
	}
	if _, err := os.Stat(filepath.Join(dir, "server.d")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("first run created a hand-written server.d drop-in: %v", err)
	}
	if first.Server.Database.URL != databaseURL || first.Server.Cache.URL != "redis://cache.example.test/0" {
		t.Fatal("seeded connection URLs were not loaded")
	}
	secretData, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	secretMarker := testStringFromBytes(0x73, 0x65, 0x63, 0x72, 0x65, 0x74) + "@db.example.test"
	if strings.Contains(string(secretData), secretMarker) || !strings.Contains(string(secretData), "enc:v1:") {
		t.Fatal("credential URL was not encrypted in secrets.yml")
	}
	t.Setenv("APPLICATION_NAME", "Later title")
	t.Setenv("APPLICATION_TAGLINE", "Later tagline")
	t.Setenv("DATABASE_URL", laterDatabaseURL)
	t.Setenv("CACHE_URL", "redis://other.example.test")
	t.Setenv("DATABASE_DRIVER", "mysql")
	t.Setenv("I2P_ENABLED", "false")
	second, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if second.Server.Branding.Title != "First title" || second.Server.Branding.Tagline != "First tagline" {
		t.Fatal("later init-only branding changed saved values")
	}
	if second.Server.Database.URL != first.Server.Database.URL || second.Server.Cache.URL != first.Server.Cache.URL {
		t.Fatal("later connection environment changed saved values")
	}
	if !second.Server.I2P.Enabled {
		t.Fatal("later I2P_ENABLED changed the saved first-run value")
	}
}

func TestLoadNormalizesLibSQLURLTokenIntoSecrets(t *testing.T) {
	dir := t.TempDir()
	for _, key := range []string{"DATABASE_URL", "DB_TYPE", "DATABASE_DRIVER", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_TOKEN"} {
		t.Setenv(key, "")
	}
	if _, err := LoadServerConfigFromDir(dir); err != nil {
		t.Fatalf("create initial config: %v", err)
	}
	if err := SetServerValues(dir, map[string]any{
		"db.driver": "libsql",
	}); err != nil {
		t.Fatalf("set libSQL config: %v", err)
	}
	if err := SetSecretConfigValues(dir, map[string]any{
		"db.url": "libsql://db.example.test?authToken=token-value&tls=true",
	}); err != nil {
		t.Fatalf("set libSQL URL secret: %v", err)
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("load and normalize libSQL config: %v", err)
	}
	if cfg.Server.Database.Token != "token-value" || cfg.Server.Database.URL != "libsql://db.example.test" {
		t.Fatalf("normalized libSQL config = URL %q, token %q", cfg.Server.Database.URL, cfg.Server.Database.Token)
	}
	serverYAML, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	secretsYAML, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverYAML), "token-value") || strings.Contains(string(secretsYAML), "token-value") || !strings.Contains(string(secretsYAML), "enc:v1:") {
		t.Fatal("libSQL URL token was not stored only as an encrypted secret")
	}
}

func TestFirstRunSeparateDatabaseAndCacheEnvironmentIsPersistedSecurely(t *testing.T) {
	dir := t.TempDir()
	for name, value := range map[string]string{
		"DATABASE_URL": "", "CACHE_URL": "", "DATABASE_DRIVER": "",
		"DB_TYPE": "postgres", "DB_HOST": "db.example.test", "DB_PORT": "5544",
		"DB_NAME": "caslink", "DB_USER": "app-user", "DB_PASSWORD": "db-secret-value", "DB_TOKEN": "",
		"CACHE_TYPE": "redis", "CACHE_HOST": "cache.example.test", "CACHE_PORT": "6380",
		"CACHE_DB": "3", "CACHE_USER": "cache-user", "CACHE_PASSWORD": "cache-secret-value",
	} {
		t.Setenv(name, value)
	}

	first, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("load first-run config: %v", err)
	}
	db := first.Server.Database
	if db.Driver != "postgres" || db.Host != "db.example.test" || db.Port != 5544 || db.Name != "caslink" || db.Username != "app-user" || db.Password != "db-secret-value" {
		t.Fatalf("separate database environment was not loaded: %+v", db)
	}
	cache := first.Server.Cache
	if cache.Type != "redis" || cache.Host != "cache.example.test" || cache.Port != 6380 || cache.DB != 3 || cache.Username != "cache-user" || cache.Password != "cache-secret-value" {
		t.Fatalf("separate cache environment was not loaded: %+v", cache)
	}

	serverConfig, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatalf("read server.yml: %v", err)
	}
	if strings.Contains(string(serverConfig), "db-secret-value") || strings.Contains(string(serverConfig), "cache-secret-value") {
		t.Fatal("connection credentials were written to server.yml")
	}
	secretConfig, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	if strings.Contains(string(secretConfig), "db-secret-value") || strings.Contains(string(secretConfig), "cache-secret-value") || strings.Count(string(secretConfig), "enc:v1:") != 2 {
		t.Fatal("database and cache passwords were not encrypted in secrets.yml")
	}

	t.Setenv("DB_HOST", "changed-db.example.test")
	t.Setenv("DB_PASSWORD", "changed-db-secret")
	t.Setenv("CACHE_HOST", "changed-cache.example.test")
	t.Setenv("CACHE_PASSWORD", "changed-cache-secret")
	second, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("reload config: %v", err)
	}
	if second.Server.Database.Host != db.Host || second.Server.Database.Password != db.Password || second.Server.Cache.Host != cache.Host || second.Server.Cache.Password != cache.Password {
		t.Fatal("later init-only variables changed the saved database or cache settings")
	}
}

func TestFirstRunUnixCacheHostStoresSeparateCredentials(t *testing.T) {
	dir := t.TempDir()
	for name, value := range map[string]string{
		"DATABASE_URL": "", "DB_TYPE": "", "DATABASE_DRIVER": "", "DB_HOST": "", "DB_PASSWORD": "", "DB_TOKEN": "",
		"CACHE_URL": "", "CACHE_TYPE": "", "CACHE_HOST": "unix:///run/valkey/valkey.sock",
		"CACHE_PORT": "6399", "CACHE_DB": "2", "CACHE_USER": "cache-user", "CACHE_PASSWORD": "unix-secret-value",
	} {
		t.Setenv(name, value)
	}
	loaded, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("load first-run config: %v", err)
	}
	if loaded.Server.Cache.Type != "valkey" || loaded.Server.Cache.URL != "" || loaded.Server.Cache.Host != "unix:///run/valkey/valkey.sock" || loaded.Server.Cache.Username != "cache-user" || loaded.Server.Cache.DB != 2 || loaded.Server.Cache.Password != "unix-secret-value" {
		t.Fatalf("Unix cache connection was not loaded: %+v", loaded.Server.Cache)
	}
	if loaded.Server.Cache.Port == 6399 {
		t.Fatal("CACHE_PORT must be ignored for a Unix socket")
	}
	serverConfig, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatalf("read server.yml: %v", err)
	}
	secretConfig, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	if !strings.Contains(string(serverConfig), "unix:///run/valkey/valkey.sock") || strings.Contains(string(serverConfig), "unix-secret-value") || strings.Contains(string(secretConfig), "unix-secret-value") || !strings.Contains(string(secretConfig), "enc:v1:") {
		t.Fatal("Unix cache host or password was not stored in its separate configuration file")
	}
}

func TestFirstRunIgnoresUnsupportedConnectionPartsAndPrefixes(t *testing.T) {
	dir := t.TempDir()
	defaults := DefaultConfig()
	t.Setenv("DATABASE_HOST", "unsupported-db")
	t.Setenv("CASLINK_DATABASE_URL", "postgres://bad.example.test/db")
	got, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.Server.Database.Host != defaults.Server.Database.Host || got.Server.Cache.Host != defaults.Server.Cache.Host || got.Server.Cache.Type != defaults.Server.Cache.Type || got.Server.Database.URL != defaults.Server.Database.URL {
		t.Fatalf("unsupported variables changed defaults: db=%+v cache=%+v", got.Server.Database, got.Server.Cache)
	}
}

// TestParseIntValid covers parseInt on well-formed non-negative integers of
// various magnitudes.
func TestParseIntValid(t *testing.T) {
	tests := map[string]int{
		"0":     0,
		"5":     5,
		"120":   120,
		"65535": 65535,
	}
	for in, want := range tests {
		if got := parseInt(in); got != want {
			t.Errorf("parseInt(%q) = %d, want %d", in, got, want)
		}
	}
}

// TestParseIntInvalid covers parseInt's documented behavior of returning 0
// for empty input or any non-digit character (including negative signs,
// decimals, and letters).
func TestParseIntInvalid(t *testing.T) {
	tests := []string{"", "abc", "-5", "1.5", "12a", "a12", " 5", "5 "}
	for _, in := range tests {
		if got := parseInt(in); got != 0 {
			t.Errorf("parseInt(%q) = %d, want 0", in, got)
		}
	}
}

// TestEnsureEncryptionKeyIsNoOpWhenAlreadySet ensures ensureEncryptionKey
// never regenerates an already-present key.
func TestEnsureEncryptionKeyIsNoOpWhenAlreadySet(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Security.EncryptionKey = "already-set-value"
	cfg.Server.Security.EncryptionKeyVersion = 7

	if err := ensureEncryptionKey(cfg); err != nil {
		t.Fatalf("ensureEncryptionKey: %v", err)
	}
	if cfg.Server.Security.EncryptionKey != "already-set-value" {
		t.Error("ensureEncryptionKey must not overwrite an existing key")
	}
	if cfg.Server.Security.EncryptionKeyVersion != 7 {
		t.Error("ensureEncryptionKey must not touch an existing key's version")
	}
}

// TestEnsureEncryptionKeyGeneratesFreshKey covers the empty-key path,
// including that the version is initialized to 1 and two independently
// generated keys are not equal (basic randomness sanity check).
func TestEnsureEncryptionKeyGeneratesFreshKey(t *testing.T) {
	cfgA := &ServerConfig{}
	if err := ensureEncryptionKey(cfgA); err != nil {
		t.Fatalf("ensureEncryptionKey: %v", err)
	}
	if cfgA.Server.Security.EncryptionKey == "" {
		t.Fatal("expected a non-empty generated key")
	}
	if cfgA.Server.Security.EncryptionKeyVersion != 1 {
		t.Errorf("EncryptionKeyVersion = %d, want 1", cfgA.Server.Security.EncryptionKeyVersion)
	}

	cfgB := &ServerConfig{}
	if err := ensureEncryptionKey(cfgB); err != nil {
		t.Fatalf("ensureEncryptionKey: %v", err)
	}
	if cfgA.Server.Security.EncryptionKey == cfgB.Server.Security.EncryptionKey {
		t.Error("two independently generated encryption keys must not collide")
	}
}

// TestDefaultConfigHostnameFallback ensures DefaultConfig never invents a
// localhost URL source when the runtime hostname is unavailable.
func TestDefaultConfigHostnameFallback(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Server.FQDN == "localhost" {
		t.Error("DefaultConfig must not use localhost as a URL hostname")
	}
}

// TestLoadRejectsConfigDirThatIsAFile covers LoadServerConfigFromDir() being pointed at a
// config directory path that is itself a file (not a directory), which
// must surface as an error rather than panicking.
func TestLoadRejectsConfigDirThatIsAFile(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("not a directory"), 0600); err != nil {
		t.Fatalf("write blocker file: %v", err)
	}

	// configDir itself is a regular file, so server.yml can never be created
	// under it.
	if _, err := LoadServerConfigFromDir(blocker); err == nil {
		t.Fatal("expected an error when configDir is a regular file, got nil")
	}
}

func TestLoadRejectsServerDropInPathThatIsAFile(t *testing.T) {
	configDir := t.TempDir()
	dropInPath := filepath.Join(configDir, "server.d")
	if err := os.WriteFile(dropInPath, []byte("invalid directory"), 0600); err != nil {
		t.Fatalf("write server.d blocker: %v", err)
	}
	if err := ensurePrivateConfigSources(configDir); err == nil {
		t.Fatal("expected non-directory server.d path to be rejected")
	}
}

func TestValidateReloadSourcesRejectsMalformedEditWithoutChangingIt(t *testing.T) {
	configDir := t.TempDir()
	path := filepath.Join(configDir, "server.yml")
	original := []byte("server:\n  port: [invalid\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatalf("write malformed config: %v", err)
	}
	if err := ValidateReloadSources(configDir); err == nil {
		t.Fatal("expected malformed configuration to be rejected")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read rejected config: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("rejected config changed: got %q, want %q", got, original)
	}
}

func TestValidateReloadSourcesRejectsWrongContainerType(t *testing.T) {
	configDir := t.TempDir()
	path := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  port: []\n"), 0600); err != nil {
		t.Fatalf("write wrong-type config: %v", err)
	}
	if err := ValidateReloadSources(configDir); err == nil {
		t.Fatal("expected wrong configuration container type to be rejected")
	}
}

func TestLoadServerConfigForReloadDoesNotPersistLegacyMigration(t *testing.T) {
	configDir := t.TempDir()
	path := filepath.Join(configDir, "server.yml")
	original := []byte("server:\n  port: 8080\n  admin:\n    path: control-room\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}
	candidate, err := LoadServerConfigForReload(configDir)
	if err != nil {
		t.Fatalf("load reload candidate: %v", err)
	}
	if candidate.Server.AdminPath != "control-room" {
		t.Fatalf("candidate admin path = %q, want migrated value", candidate.Server.AdminPath)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read original config: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("reload candidate changed source config: got %q, want %q", got, original)
	}
}

func TestRegistrationModeGating(t *testing.T) {
	cases := []struct {
		name        string
		enabled     bool
		mode        string
		wantNorm    string
		wantAllowed bool
		wantInvite  bool
	}{
		{"open default", true, "open", "open", true, true},
		{"empty defaults to open", true, "", "open", true, true},
		{"unknown defaults to open", true, "bogus", "open", true, true},
		{"mixed case open", true, "OpEn", "open", true, true},
		{"invite blocks public but honors links", true, "invite", "invite", false, true},
		{"admin_only blocks public but honors links", true, "admin_only", "admin_only", false, true},
		{"disabled blocks public and rejects links", true, "disabled", "disabled", false, false},
		{"registration disabled blocks even open", false, "open", "open", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := RegistrationConfig{Enabled: tc.enabled, Mode: tc.mode}
			if got := r.NormalizedMode(); got != tc.wantNorm {
				t.Errorf("NormalizedMode() = %q, want %q", got, tc.wantNorm)
			}
			if got := r.PublicSelfRegistrationAllowed(); got != tc.wantAllowed {
				t.Errorf("PublicSelfRegistrationAllowed() = %v, want %v", got, tc.wantAllowed)
			}
			if got := r.InviteAcceptanceAllowed(); got != tc.wantInvite {
				t.Errorf("InviteAcceptanceAllowed() = %v, want %v", got, tc.wantInvite)
			}
		})
	}
}

func TestRegistrationInviteExpirationDefaultsAndValidation(t *testing.T) {
	for _, tc := range []struct {
		value string
		ttl   time.Duration
	}{
		{value: "1h", ttl: time.Hour},
		{value: "6h", ttl: 6 * time.Hour},
		{value: "24h", ttl: 24 * time.Hour},
		{value: "48h", ttl: 48 * time.Hour},
		{value: "7d", ttl: 7 * 24 * time.Hour},
	} {
		registration := RegistrationConfig{InviteExpiration: tc.value}
		if got := registration.NormalizedInviteExpiration(); got != tc.value {
			t.Errorf("NormalizedInviteExpiration(%q) = %q, want %q", tc.value, got, tc.value)
		}
		if got := registration.InviteExpirationDuration(); got != tc.ttl {
			t.Errorf("InviteExpirationDuration(%q) = %s, want %s", tc.value, got, tc.ttl)
		}
	}
	for _, value := range []string{"", "fortnight", " 7 days "} {
		registration := RegistrationConfig{InviteExpiration: value}
		if got := registration.NormalizedInviteExpiration(); got != DefaultInviteExpiration {
			t.Errorf("NormalizedInviteExpiration(%q) = %q, want %q", value, got, DefaultInviteExpiration)
		}
		if got := registration.InviteExpirationDuration(); got != 7*24*time.Hour {
			t.Errorf("InviteExpirationDuration(%q) = %s, want 168h", value, got)
		}
	}
	cfg := DefaultConfig()
	cfg.Server.Users.Registration.InviteExpiration = "fortnight"
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if got := cfg.Server.Users.Registration.InviteExpiration; got != DefaultInviteExpiration {
		t.Fatalf("validated invite expiration = %q, want %q", got, DefaultInviteExpiration)
	}
}

func TestOrganizationLifetimeDefaultsAndValidation(t *testing.T) {
	cfg := DefaultConfig()
	if got := cfg.Server.Orgs.Invites.Duration(); got != 7*24*time.Hour {
		t.Fatalf("default org invite lifetime = %s, want 168h", got)
	}
	for _, days := range []int{1, 7, 14, 30} {
		cfg.Server.Orgs.Invites.ExpirationDays = days
		if got := cfg.Server.Orgs.Invites.Duration(); got != time.Duration(days)*24*time.Hour {
			t.Errorf("org invite lifetime for %d days = %s", days, got)
		}
	}
	cfg.Server.Orgs.Invites.ExpirationDays = 2
	cfg.Server.Orgs.Tokens.ExpirationDays = 4000
	cfg.Server.Orgs.Tokens.MaxExpiryDays = 30
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if cfg.Server.Orgs.Invites.ExpirationDays != 7 {
		t.Errorf("invalid org invite expiry normalized to %d days", cfg.Server.Orgs.Invites.ExpirationDays)
	}
	if cfg.Server.Orgs.Tokens.ExpirationDays != 90 || cfg.Server.Orgs.Tokens.MaxExpiryDays != 365 {
		t.Errorf("invalid org token policy normalized to %d/%d days", cfg.Server.Orgs.Tokens.ExpirationDays, cfg.Server.Orgs.Tokens.MaxExpiryDays)
	}
}

func TestOrgCreationModeGating(t *testing.T) {
	cases := []struct {
		name        string
		enabled     bool
		mode        string
		wantNorm    string
		wantAllowed bool
	}{
		{"open default", true, "open", "open", true},
		{"empty defaults to open", true, "", "open", true},
		{"unknown defaults to open", true, "bogus", "open", true},
		{"invite blocks self-service", true, "invite", "invite", false},
		{"admin_only blocks self-service", true, "admin_only", "admin_only", false},
		{"disabled blocks self-service", true, "disabled", "disabled", false},
		{"feature disabled blocks open", false, "open", "open", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := OrganizationsConfig{
				Enabled:  tc.enabled,
				Creation: OrgCreationConfig{Mode: tc.mode},
			}
			if got := o.NormalizedCreationMode(); got != tc.wantNorm {
				t.Errorf("NormalizedCreationMode() = %q, want %q", got, tc.wantNorm)
			}
			if got := o.AuthenticatedCreationAllowed(); got != tc.wantAllowed {
				t.Errorf("AuthenticatedCreationAllowed() = %v, want %v", got, tc.wantAllowed)
			}
		})
	}
}

func TestOrgCreationInviteAllowed(t *testing.T) {
	cases := []struct {
		name    string
		enabled bool
		mode    string
		want    bool
	}{
		{"open honors creation invites", true, "open", true},
		{"invite honors creation invites", true, "invite", true},
		{"admin_only forbids creation invites", true, "admin_only", false},
		{"disabled forbids creation invites", true, "disabled", false},
		{"feature disabled forbids creation invites", false, "invite", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := OrganizationsConfig{
				Enabled:  tc.enabled,
				Creation: OrgCreationConfig{Mode: tc.mode},
			}
			if got := o.OrgCreationInviteAllowed(); got != tc.want {
				t.Errorf("OrgCreationInviteAllowed() = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestResolvedAPIVersion covers the API version normalization and fallback
// rules (PART 14): empty or invalid values fall back to "v1", valid lowercase
// alphanumeric segments pass through, and whitespace/case are normalized.
func TestResolvedAPIVersion(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "v1"},
		{"v1", "v1"},
		{"v2", "v2"},
		{"v2beta", "v2beta"},
		{"  v3  ", "v3"},
		{"V1", "v1"},
		{"v-1", "v1"}, // hyphen invalid → fallback
		{"v/1", "v1"}, // slash invalid → fallback
		{"v 1", "v1"}, // internal space invalid → fallback
		{"v1!", "v1"}, // punctuation invalid → fallback
	}
	for _, tc := range cases {
		s := ServerSettings{APIVersion: tc.in}
		if got := s.ResolvedAPIVersion(); got != tc.want {
			t.Errorf("ResolvedAPIVersion(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestAPIBasePath confirms the mount prefix is always "/api/" + the resolved
// version (PART 13/14).
func TestAPIBasePath(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "/api/v1"},
		{"v1", "/api/v1"},
		{"v2", "/api/v2"},
		{"bogus!", "/api/v1"}, // invalid char → fallback to v1
	}
	for _, tc := range cases {
		s := ServerSettings{APIVersion: tc.in}
		if got := s.APIBasePath(); got != tc.want {
			t.Errorf("APIBasePath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestDefaultConfigAPIVersion ensures the default config ships a valid API
// version so a fresh install serves routes under /api/v1.
func TestDefaultConfigAPIVersion(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Server.APIVersion != "v1" {
		t.Errorf("DefaultConfig APIVersion = %q, want v1", cfg.Server.APIVersion)
	}
	if got := cfg.Server.APIBasePath(); got != "/api/v1" {
		t.Errorf("DefaultConfig APIBasePath = %q, want /api/v1", got)
	}
}

func TestAnonymousURLCreationDefaultsEnabledAndCanBeDisabled(t *testing.T) {
	cfg := DefaultConfig()
	if !cfg.Caslink.URL.AllowAnonymousCreation {
		t.Fatal("anonymous URL creation should be enabled for a zero-configuration first run")
	}
	if err := yaml.Unmarshal([]byte("caslink:\n  url:\n    allow_anonymous_creation: false\n"), &cfg); err != nil {
		t.Fatalf("unmarshal anonymous URL creation setting: %v", err)
	}
	if cfg.Caslink.URL.AllowAnonymousCreation {
		t.Fatal("explicitly disabled anonymous URL creation was ignored")
	}
}

func TestMaintenanceSelfHealingConfigurationDefaultsAndValidation(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Server.Maintenance.SelfHealing.RetryInterval != "30s" || cfg.Server.Maintenance.SelfHealing.MaxAttempts != 0 {
		t.Fatalf("maintenance self-healing defaults = %+v", cfg.Server.Maintenance.SelfHealing)
	}
	if cfg.Server.Maintenance.Cleanup.DiskThreshold != 90 || cfg.Server.Maintenance.Cleanup.LogRetentionDays != 7 {
		t.Fatalf("maintenance cleanup defaults = %+v", cfg.Server.Maintenance.Cleanup)
	}
	cfg.Server.Maintenance.SelfHealing.RetryInterval = "never"
	cfg.Server.Maintenance.SelfHealing.MaxAttempts = -1
	cfg.Server.Maintenance.Cleanup.DiskThreshold = 101
	cfg.Server.Maintenance.Cleanup.LogRetentionDays = 0
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	if cfg.Server.Maintenance.SelfHealing.RetryInterval != "30s" || cfg.Server.Maintenance.SelfHealing.MaxAttempts != 0 {
		t.Fatalf("invalid maintenance configuration was not defaulted: %+v", cfg.Server.Maintenance.SelfHealing)
	}
	if cfg.Server.Maintenance.Cleanup.DiskThreshold != 90 {
		t.Fatalf("invalid disk threshold was not defaulted: %+v", cfg.Server.Maintenance.Cleanup)
	}
	if cfg.Server.Maintenance.Cleanup.LogRetentionDays != 7 {
		t.Fatalf("invalid log retention was not defaulted: %+v", cfg.Server.Maintenance.Cleanup)
	}
}

func TestFederationConfigUsesDatabasePeerRegistry(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Server.Features.Federation.Enabled {
		t.Fatal("federation must be disabled by default")
	}
	encoded, err := yaml.Marshal(cfg.Server.Features.Federation)
	if err != nil {
		t.Fatalf("marshal federation config: %v", err)
	}
	if strings.Contains(string(encoded), "instances:") {
		t.Fatalf("federation config must not serialize a second peer registry: %s", encoded)
	}

	var legacy FederationConfig
	if err := yaml.Unmarshal([]byte("enabled: true\ninstances:\n  - https://peer.example\n"), &legacy); err != nil {
		t.Fatalf("unmarshal legacy federation config: %v", err)
	}
	if !legacy.Enabled {
		t.Fatal("legacy enabled setting was not preserved")
	}
}

func TestNotificationEmailEventDefaultsAndValidation(t *testing.T) {
	want := map[string]bool{
		"startup": false, "shutdown": false, "backup_complete": false, "backup_failed": true,
		"ssl_expiring": true, "ssl_renewed": false, "ssl_renewal_failed": true, "login_alert": true,
		"security_alert": true, "scheduler_error": true, "password_changed": true, "token_regenerated": true,
		"update_available": false, "update_installed": true, "update_failed": true, "update_staged": true,
	}
	cfg := DefaultConfig()
	for event, enabled := range want {
		if cfg.Server.Notifications.Email.Events[event] != enabled {
			t.Errorf("default event %q = %v, want %v", event, cfg.Server.Notifications.Email.Events[event], enabled)
		}
	}
	cfg.Server.Notifications.Email.Events["backup_failed"] = false
	cfg.Server.Notifications.Email.Events["unknown"] = true
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if cfg.Server.Notifications.Email.Events["backup_failed"] {
		t.Fatal("explicit false event override was not preserved")
	}
	if _, ok := cfg.Server.Notifications.Email.Events["unknown"]; ok {
		t.Fatal("unknown notification email event was retained")
	}
	if len(cfg.Server.Notifications.Email.Events) != len(want) {
		t.Fatalf("validated event count = %d, want %d", len(cfg.Server.Notifications.Email.Events), len(want))
	}
}

func TestDatabaseNativeConnectionDriverAndCredentialDetection(t *testing.T) {
	tests := []struct {
		connection string
		driver     string
		secret     bool
	}{
		{"host=db.example dbname=app password='one two'", "postgres", true},
		{"Server=db.example;Database=app;" + testStringFromBytes(0x50, 0x61, 0x73, 0x73, 0x77, 0x6f, 0x72, 0x64, 0x3d, 0x7b, 0x6f, 0x6e, 0x65, 0x3b, 0x74, 0x77, 0x6f, 0x7d), "mssql", true},
		{"host=db.example dbname=app user=svc", "postgres", false},
		{"Server=db.example;Database=app;Encrypt=True", "mssql", false},
	}
	for _, test := range tests {
		if got := databaseDriverFromURL(test.connection); got != test.driver {
			t.Errorf("databaseDriverFromURL(%q) = %q, want %q", test.connection, got, test.driver)
		}
		if got := hasConnectionCredential(test.connection); got != test.secret {
			t.Errorf("hasConnectionCredential(%q) = %v, want %v", test.connection, got, test.secret)
		}
	}
}

func TestLegacyRateLimitAliasesMigrateToCanonicalSection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	original := []byte("rate_limit:\n  read:\n    requests: 77\n    window: 60\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacyRateLimitConfig([]string{path}); err != nil {
		t.Fatal(err)
	}
	updated, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(updated), "limit:") || strings.Contains(string(updated), "rate_limit:") {
		t.Fatalf("legacy alias was not renamed: err=%v content=%s", err, updated)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil || string(backup) != string(original) {
		t.Fatalf("backup does not preserve original bytes: err=%v content=%s", err, backup)
	}
}

func TestLegacyServerSecurityMigratesToRootSection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	original := []byte("server:\n  security:\n    account_lockout:\n      soft_lock_attempts: 9\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacySecurityConfig([]string{path}); err != nil {
		t.Fatal(err)
	}
	updated, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(updated), "security:") || strings.Contains(string(updated), "server:\n  security:") {
		t.Fatalf("legacy server.security was not migrated: err=%v content=%s", err, updated)
	}
	var cfg ServerConfig
	if err := yaml.Unmarshal(updated, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Security.AccountLockout.SoftLockAttempts != 9 || cfg.Security.AccountLockout.SoftLockAttempts != 9 {
		t.Fatalf("root security settings were not shared with runtime adapter: root=%+v server=%+v", cfg.Security, cfg.Server.Security)
	}
	encoded, err := yaml.Marshal(DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "server:\n  security:") || !strings.Contains(string(encoded), "security:") {
		t.Fatalf("defaults do not serialize security at root: %s", encoded)
	}
}

func TestLegacySecurityEncryptionKeyMovesToSecrets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	original := []byte("security:\n  encryption_key: legacy-key\n  encryption_key_version: 3\n  account_lockout:\n    soft_lock_attempts: 9\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacySecuritySecrets(dir, []string{path}, "legacy-key", 3); err != nil {
		t.Fatal(err)
	}
	updated, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(updated), "encryption_key") || !strings.Contains(string(updated), "soft_lock_attempts: 9") {
		t.Fatalf("source config did not keep nonsensitive settings and remove the key: err=%v content=%s", err, updated)
	}
	secret, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil || !strings.Contains(string(secret), "encryption_key: legacy-key") || !strings.Contains(string(secret), "encryption_key_version: 3") {
		t.Fatalf("key was not moved to secrets.yml: err=%v content=%s", err, secret)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil || string(backup) != string(original) {
		t.Fatalf("source backup does not preserve original bytes: err=%v content=%s", err, backup)
	}
}

func TestLegacyWebSecurityFieldsMigrateToCanonicalWebKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	original := []byte("server:\n  security:\n    hsts:\n      enabled: false\n    csrf:\n      enabled: false\n    nel:\n      enabled: false\n    headers:\n      clear_site_data:\n        logout: false\n      obsolete: true\n  security_headers:\n    hsts: false\n    hsts_max_age: 3600\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacyWebSecurityConfig([]string{path}); err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacySecurityConfig([]string{path}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	for _, path := range [][]string{
		{"web", "hsts", "enabled"}, {"web", "hsts", "max_age_seconds"},
		{"web", "csrf", "enabled"}, {"web", "headers", "nel_enabled"},
		{"web", "headers", "clear_site_data_logout"},
	} {
		if _, ok := configPathValue(root, strings.Join(path, ".")); !ok {
			t.Errorf("migrated setting %s is missing: %#v", strings.Join(path, "."), root)
		}
	}
	_, legacyHSTS := configPathValue(root, "security.hsts")
	_, obsoleteHeader := configPathValue(root, "web.headers.obsolete")
	if legacyHSTS || obsoleteHeader {
		t.Fatalf("obsolete security settings were retained in the active configuration: %#v", root)
	}
}

func TestLegacyRateLimitAliasConflictUsesDefaultsAtRuntime(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	original := []byte("rate_limit:\n  read:\n    requests: 77\nlimits:\n  read:\n    requests: 88\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacyRateLimitConfig([]string{path}); err != nil {
		t.Fatal(err)
	}
	if !hasLegacyRateLimitConflict([]string{path}) {
		t.Fatal("conflicting aliases were not marked for degraded health")
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil || string(backup) != string(original) {
		t.Fatalf("conflict backup does not preserve original bytes: err=%v content=%s", err, backup)
	}
	var layer map[string]any
	if err := yaml.Unmarshal(original, &layer); err != nil {
		t.Fatal(err)
	}
	normalizeLegacyRateLimitLayer(layer)
	limit, exists := layer["limit"].(map[string]any)
	if !exists || len(limit) != 0 {
		t.Fatalf("conflicting keys should be omitted while defaults apply: %#v", layer)
	}
	if _, exists := layer["rate_limit"]; exists {
		t.Fatalf("legacy aliases should be ignored for this load: %#v", layer)
	}
}

func TestLegacyRateLimitAliasConflictDefaultsOnlyConflictedKeys(t *testing.T) {
	var layer map[string]any
	data := []byte("rate_limit:\n  read:\n    requests: 77\n    window: 60\n  write:\n    requests: 12\n    window: 60\nlimits:\n  read:\n    requests: 88\n    window: 60\n  write:\n    requests: 12\n    window: 60\n")
	if err := yaml.Unmarshal(data, &layer); err != nil {
		t.Fatal(err)
	}
	normalizeLegacyRateLimitLayer(layer)
	limit, ok := layer["limit"].(map[string]any)
	if !ok {
		t.Fatalf("non-conflicting legacy rate limits were discarded: %#v", layer)
	}
	read := limit["read"].(map[string]any)
	if _, exists := read["requests"]; exists || read["window"] != 60 {
		t.Fatalf("conflict was not isolated to read.requests: %#v", read)
	}
	write := limit["write"].(map[string]any)
	if write["requests"] != 12 || write["window"] != 60 {
		t.Fatalf("equal legacy values were not migrated: %#v", write)
	}
}
