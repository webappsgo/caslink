package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"gopkg.in/yaml.v3"
)

func TestEnsureMetricsTokensUsesCanonicalSecretPathsAndMigratesLegacyTokens(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.yml")
	original := "server:\n  metrics:\n    auth:\n      tokens:\n        prometheus: old-prom\n        grafana: old-graf\n        loki: old-loki\n"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	tokens, generated, err := EnsureMetricsServiceTokens(dir)
	if err != nil {
		t.Fatalf("ensure metrics tokens: %v", err)
	}
	if tokens.Prometheus != "old-prom" || tokens.Grafana != "old-graf" || tokens.Loki != "old-loki" {
		t.Fatalf("tokens = %+v", tokens)
	}
	if len(generated) != 0 {
		t.Fatalf("legacy tokens unexpectedly regenerated: %v", generated)
	}
	var root map[string]any
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	metrics := root["metrics"].(map[string]any)
	if metrics["prometheus"].(map[string]any)["token"] != "old-prom" || metrics["grafana"].(map[string]any)["token"] != "old-graf" || metrics["loki"].(map[string]any)["token"].(map[string]any)["pull"] != "old-loki" {
		t.Fatalf("canonical metrics secrets = %#v", metrics)
	}
	if _, exists := nestedValue(root, []string{"server", "metrics", "auth", "tokens"}).(map[string]any); exists {
		t.Fatal("legacy token namespace remains")
	}
}

func TestEnsureMetricsTokensMigratesRootLegacyNamespace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.yml")
	original := "metrics:\n  auth:\n    tokens:\n      prometheus: root-prom\n      grafana: root-graf\n      loki: root-loki\n"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	tokens, generated, err := EnsureMetricsServiceTokens(dir)
	if err != nil {
		t.Fatalf("ensure metrics tokens: %v", err)
	}
	if tokens.Prometheus != "root-prom" || tokens.Grafana != "root-graf" || tokens.Loki != "root-loki" || len(generated) != 0 {
		t.Fatalf("tokens=%+v generated=%v", tokens, generated)
	}
	var root map[string]any
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	if _, exists := nestedValue(root, []string{"metrics", "auth", "tokens"}).(map[string]any); exists {
		t.Fatal("root legacy metrics token namespace remains")
	}
}

func TestSetSecretValueAcceptsCanonicalMetricsRoot(t *testing.T) {
	dir := t.TempDir()
	if err := SetSecretValue(dir, "metrics.loki.token.pull", "pull-token"); err != nil {
		t.Fatalf("write metrics token: %v", err)
	}
	value, exists, err := GetSecretValue(dir, "metrics.loki.token.pull")
	if err != nil || !exists || value != "pull-token" {
		t.Fatalf("read metrics token = (%q,%v,%v)", value, exists, err)
	}
	if err := RemoveSecretValue(dir, "metrics.loki.token.pull"); err != nil {
		t.Fatalf("remove metrics token: %v", err)
	}
	if _, exists, err := GetSecretValue(dir, "metrics.loki.token.pull"); err != nil || exists {
		t.Fatalf("removed metrics token still exists: exists=%v err=%v", exists, err)
	}
}

func TestSetBackupEncryptionPasswordEncryptsAndEnables(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	if err := ensureEncryptionKey(cfg); err != nil {
		t.Fatal(err)
	}
	if err := SetBackupEncryptionPassword(dir, cfg, "scheduled-secret"); err != nil {
		t.Fatalf("SetBackupEncryptionPassword: %v", err)
	}
	stored, found, err := GetSecretValue(dir, "backup.encryption.password")
	if err != nil || !found || !strings.HasPrefix(stored, "enc:v1:") {
		t.Fatalf("stored password is not encrypted: found=%t err=%v", found, err)
	}
	key, err := appcrypto.DecodeKey(cfg.Server.Security.EncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := DecryptSecretValue(key, stored)
	if err != nil || plaintext != "scheduled-secret" {
		t.Fatalf("decrypted scheduled password=%q err=%v", plaintext, err)
	}
	loaded, err := LoadServerConfigFromDir(dir)
	if err != nil || !loaded.Server.Backup.Encryption.Enabled {
		t.Fatalf("loaded backup encryption enabled=%t err=%v", loaded.Server.Backup.Encryption.Enabled, err)
	}
}

func TestCVEAPIKeyUsesRootDataNamespaceInSecrets(t *testing.T) {
	dir := t.TempDir()
	if err := SetSecretConfigValues(dir, map[string]any{"data.cve.api_key": "nvd-secret"}); err != nil {
		t.Fatalf("save NVD API key: %v", err)
	}
	got, found, err := GetSecretValue(dir, "data.cve.api_key")
	if err != nil || !found || got != "nvd-secret" {
		t.Fatalf("read NVD API key = %q, found=%t, err=%v", got, found, err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "server:") || !strings.Contains(string(data), "data:") {
		t.Fatalf("NVD API key stored under wrong namespace: %s", data)
	}
	if err := DeleteSecretConfigValue(dir, "data.cve.api_key"); err != nil {
		t.Fatalf("delete NVD API key: %v", err)
	}
	if _, found, err := GetSecretValue(dir, "data.cve.api_key"); err != nil || found {
		t.Fatalf("NVD API key remains after delete: found=%t err=%v", found, err)
	}
}

func TestSSLSecretUsesRootNamespaceInSecrets(t *testing.T) {
	dir := t.TempDir()
	if err := SetSecretConfigValues(dir, map[string]any{"ssl.letsencrypt.dns_credentials": map[string]string{"CF_DNS_API_TOKEN": "enc:v1:value"}}); err != nil {
		t.Fatalf("save DNS credentials: %v", err)
	}
	value, found, err := GetSecretValue(dir, "ssl.letsencrypt.dns_credentials.CF_DNS_API_TOKEN")
	if err != nil || !found || value != "enc:v1:value" {
		t.Fatalf("read DNS credential = %q, found=%t, err=%v", value, found, err)
	}
	if err := DeleteSecretConfigValue(dir, "ssl.letsencrypt.dns_credentials"); err != nil {
		t.Fatalf("delete DNS credentials: %v", err)
	}
	if _, found, err := GetSecretValue(dir, "ssl.letsencrypt.dns_credentials.CF_DNS_API_TOKEN"); err != nil || found {
		t.Fatalf("DNS credential remains after delete: found=%t err=%v", found, err)
	}
}

func TestRemoveSecretValueOnMissingFileIsNoop(t *testing.T) {
	dir := t.TempDir()
	if err := RemoveSecretValue(dir, "server.auth.oidc.providers"); err != nil {
		t.Fatalf("remove from absent secrets file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets.yml")); !os.IsNotExist(err) {
		t.Fatalf("no-op removal created secrets.yml: err=%v", err)
	}
}

func TestGetSecretValueReadsIntegerVersion(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.yml")
	data := []byte("security:\n  encryption_key_version: 7\n")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacySecurityConfig([]string{path}); err != nil {
		t.Fatal(err)
	}
	value, found, err := GetSecretValue(dir, "security.encryption_key_version")
	if err != nil {
		t.Fatalf("GetSecretValue() error = %v", err)
	}
	if !found || value != "7" {
		t.Fatalf("GetSecretValue() = (%q, %v), want (7, true)", value, found)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != string(data) {
		t.Fatalf("security migration changed secrets.yml: err=%v", err)
	}
}

func TestOperatorAndSetupTokensArePersistedPrivately(t *testing.T) {
	dir := t.TempDir()
	token, disclosed, err := EnsureOperatorToken(dir)
	if err != nil || !disclosed || len(token) != len("adm_")+32 {
		t.Fatalf("EnsureOperatorToken() = (%q, %v, %v)", token, disclosed, err)
	}
	info, err := os.Stat(filepath.Join(dir, "secrets.yml"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml mode = %v, err=%v; want 0600", info.Mode().Perm(), err)
	}
	got, disclosed, err := EnsureOperatorToken(dir)
	if err != nil || disclosed || got != token {
		t.Fatalf("reloaded operator token = (%q, %v, %v)", got, disclosed, err)
	}

	setupToken, err := EnsureSetupToken(dir, true)
	if err != nil || len(setupToken) != 32 || !ValidateSetupToken(dir, setupToken) {
		t.Fatalf("setup token = (%q, %v), valid=%v", setupToken, err, ValidateSetupToken(dir, setupToken))
	}
	if ValidateSetupToken(dir, strings.ToUpper(setupToken)) || ValidateSetupToken(dir, setupToken[:31]) || ValidateSetupToken(dir, "00000000000000000000000000000000") {
		t.Fatal("invalid setup token was accepted")
	}
	setupPath := filepath.Join(dir, "setup_token.txt")
	info, err = os.Stat(setupPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("setup token mode = %v, err=%v; want 0600", info.Mode().Perm(), err)
	}
	if token, err := EnsureSetupToken(dir, true); err != nil || token != "" {
		t.Fatalf("existing setup token was disclosed again: (%q, %v)", token, err)
	}
	if token, err := EnsureSetupToken(dir, false); err != nil || token != "" {
		t.Fatalf("disabled setup token = (%q, %v)", token, err)
	}
	if _, err := os.Stat(setupPath); !os.IsNotExist(err) {
		t.Fatalf("setup token remains after setup is disabled: %v", err)
	}
}

func TestSecretsFileStatusAndMalformedOperatorTokenArePreserved(t *testing.T) {
	dir := t.TempDir()
	if err := SecretsFileStatus(dir); err != nil {
		t.Fatalf("missing secrets file status = %v, want readable", err)
	}
	path := filepath.Join(dir, "secrets.yml")
	if err := os.WriteFile(path, []byte("server: [\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := SecretsFileStatus(dir); err == nil {
		t.Fatal("SecretsFileStatus accepted malformed YAML")
	}
	if _, _, err := EnsureOperatorToken(dir); err == nil {
		t.Fatal("EnsureOperatorToken accepted malformed YAML")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "server: [\n" {
		t.Fatalf("malformed secrets file changed: data=%q err=%v", data, err)
	}

	if err := os.WriteFile(path, []byte("server:\n  token: 42\n"), 0600); err != nil {
		t.Fatal(err)
	}
	token, disclosed, err := EnsureOperatorToken(dir)
	if err != nil || disclosed || token != "" {
		t.Fatalf("malformed typed token = (%q, %t, %v), want empty, undisclosed, nil", token, disclosed, err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "server:\n  token: 42\n" {
		t.Fatalf("malformed typed token was replaced: data=%q err=%v", data, err)
	}
	if err := os.WriteFile(path, []byte("server:\n  token: adm_bad\n"), 0600); err != nil {
		t.Fatal(err)
	}
	token, disclosed, err = EnsureOperatorToken(dir)
	if err != nil || disclosed || token != "adm_bad" || ValidOperatorToken(token) {
		t.Fatalf("invalid string token = (%q, %t, %v), want preserved and invalid", token, disclosed, err)
	}
	data, err = os.ReadFile(path)
	if err != nil || string(data) != "server:\n  token: adm_bad\n" {
		t.Fatalf("invalid string token was replaced: data=%q err=%v", data, err)
	}
}

func TestLoadServerConfigWithMalformedSecretsDoesNotWriteSecrets(t *testing.T) {
	for _, firstRun := range []bool{false, true} {
		name := "existing-config"
		if firstRun {
			name = "first-run"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			secretsPath := filepath.Join(dir, "secrets.yml")
			malformed := []byte("server: [\n")
			if err := os.WriteFile(secretsPath, malformed, 0640); err != nil {
				t.Fatal(err)
			}
			if !firstRun {
				if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server:\n  port: 8443\n  database:\n    password: enc:v1:unreadable\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}

			cfg, err := LoadServerConfigFromDir(dir)
			if err != nil {
				t.Fatalf("LoadServerConfigFromDir: %v", err)
			}
			if cfg.Server.Security.EncryptionKey != "" {
				t.Fatal("loader generated an encryption key while secrets.yml was unreadable")
			}
			if !firstRun && cfg.Server.Database.Password != "enc:v1:unreadable" {
				t.Fatalf("unreadable encrypted database password = %q", cfg.Server.Database.Password)
			}
			got, err := os.ReadFile(secretsPath)
			if err != nil {
				t.Fatalf("read secrets.yml: %v", err)
			}
			if string(got) != string(malformed) {
				t.Fatalf("loader changed malformed secrets.yml: got %q, want %q", got, malformed)
			}
			info, err := os.Stat(secretsPath)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0600 {
				t.Fatalf("loader did not repair malformed secrets.yml permissions to 0600: mode %04o", info.Mode().Perm())
			}
		})
	}
}

func TestValidOperatorToken(t *testing.T) {
	valid := "adm_abcdefghijklmnopqrstuvwxyzABCDEF"
	if !ValidOperatorToken(valid) {
		t.Fatalf("ValidOperatorToken(%q) = false", valid)
	}
	for _, token := range []string{"", "adm_short", "adm_abcdefghijklmnopqrstuvwxyzABCDE!", "ADM_abcdefghijklmnopqrstuvwxyzABCDEF"} {
		if ValidOperatorToken(token) {
			t.Errorf("ValidOperatorToken(%q) = true", token)
		}
	}
}

func TestRotateSetupTokenInvalidatesPreviousToken(t *testing.T) {
	dir := t.TempDir()
	previous, err := EnsureSetupToken(dir, true)
	if err != nil || previous == "" {
		t.Fatalf("EnsureSetupToken() = (%q, %v)", previous, err)
	}
	setupPath := filepath.Join(dir, "setup_token.txt")
	ownershipChanged := os.Chown(setupPath, os.Getuid()+12345, os.Getgid()+12345) == nil
	before, err := os.Stat(setupPath)
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := RotateSetupToken(dir)
	if err != nil || rotated == "" || rotated == previous {
		t.Fatalf("RotateSetupToken() = (%q, %v)", rotated, err)
	}
	if ValidateSetupToken(dir, previous) || !ValidateSetupToken(dir, rotated) {
		t.Fatal("rotation did not immediately invalidate the previous token")
	}
	info, err := os.Stat(setupPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("rotated setup token mode = %v, err=%v; want 0600", info.Mode().Perm(), err)
	}
	if ownershipChanged && !sameSetupTokenOwner(before, info) {
		t.Fatal("rotation did not preserve setup token file ownership")
	}
	if _, err := RotateSetupToken(t.TempDir()); err == nil {
		t.Fatal("rotation succeeded without a pending setup token")
	}
}

func TestSetupRecoveryScopesSurviveRotation(t *testing.T) {
	dir := t.TempDir()
	if _, err := EnsureSetupToken(dir, true); err != nil {
		t.Fatal(err)
	}
	restoreToken, err := CreateSetupRecoveryTokenForScope(dir, "restore")
	if err != nil || !ValidateSetupToken(dir, restoreToken) {
		t.Fatalf("restore marker token valid=%v err=%v", ValidateSetupToken(dir, restoreToken), err)
	}
	credentialsToken, err := CreateSetupRecoveryTokenForScope(dir, "credentials")
	if err != nil || !ValidateSetupToken(dir, credentialsToken) || ValidateSetupToken(dir, restoreToken) {
		t.Fatalf("credentials marker token valid=%v err=%v", ValidateSetupToken(dir, credentialsToken), err)
	}
	marker, pending, err := ReadSetupRecoveryMarker(dir)
	if err != nil || !pending || marker.Scope != "credentials" || !marker.ReplacesRestore {
		t.Fatalf("credentials marker = %+v, pending=%v err=%v", marker, pending, err)
	}
	rotated, err := RotateSetupToken(dir)
	if err != nil || !ValidateSetupToken(dir, rotated) || ValidateSetupToken(dir, credentialsToken) {
		t.Fatalf("rotated recovery token valid=%v err=%v", ValidateSetupToken(dir, rotated), err)
	}
	marker, pending, err = ReadSetupRecoveryMarker(dir)
	if err != nil || !pending || marker.Scope != "credentials" || !marker.ReplacesRestore {
		t.Fatalf("rotated credentials marker = %+v, pending=%v err=%v", marker, pending, err)
	}
	if err := RemoveSetupRecoveryToken(dir); err != nil {
		t.Fatal(err)
	}
	if pending, err := IsSetupRecoveryPending(dir); err != nil || pending {
		t.Fatalf("recovery marker remains pending=%v err=%v", pending, err)
	}
}

func sameSetupTokenOwner(left, right os.FileInfo) bool {
	leftStat, rightStat := reflect.ValueOf(left.Sys()).Elem(), reflect.ValueOf(right.Sys()).Elem()
	for _, name := range []string{"Uid", "Gid"} {
		leftField, rightField := leftStat.FieldByName(name), rightStat.FieldByName(name)
		if !leftField.IsValid() || !rightField.IsValid() || leftField.Uint() != rightField.Uint() {
			return false
		}
	}
	return true
}

func TestSecretValueValidationAndConnectionTLSHelpers(t *testing.T) {
	dir := t.TempDir()
	if err := SetSecretValue(dir, "db.password", "secret-value"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var stored map[string]any
	if err := yaml.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	database, ok := stored["db"].(map[string]any)
	if !ok || database["password"] != "secret-value" {
		t.Fatalf("database secret is not stored under root db: %#v", stored)
	}
	if server, ok := stored["server"].(map[string]any); ok {
		if _, exists := server["db"]; exists {
			t.Fatalf("database secret was stored under server: %#v", server)
		}
	}
	for _, key := range []string{"db.password"} {
		value, found, err := GetSecretValue(dir, key)
		if err != nil || !found || value != "secret-value" {
			t.Errorf("GetSecretValue(%q) = (%q, %v, %v)", key, value, found, err)
		}
	}
	if err := SetSecretValue(dir, "../escape", "bad"); err == nil {
		t.Fatal("secret traversal key was accepted")
	}
	if _, _, err := GetSecretValue(dir, "../escape"); err == nil {
		t.Fatal("secret traversal lookup was accepted")
	}
	if value, found, err := GetSecretValue(dir, "missing.value"); err != nil || found || value != "" {
		t.Fatalf("missing secret = (%q, %v, %v)", value, found, err)
	}
	for raw, want := range map[string]bool{
		"postgres://user:" + testStringFromBytes(0x70, 0x61, 0x73, 0x73) + "@db.example/app":            true,
		"postgres://db.example/app?password=" + testStringFromBytes(0x73, 0x65, 0x63, 0x72, 0x65, 0x74): true,
		"redis://db.example/0?AuthToken=" + testStringFromBytes(0x73, 0x65, 0x63, 0x72, 0x65, 0x74):     true,
		"https://example.test/path": false,
		":bad-url":                  false,
	} {
		if got := IsConnectionURLSecret(raw); got != want {
			t.Errorf("IsConnectionURLSecret(%q) = %v, want %v", raw, got, want)
		}
	}
	payload := []byte("certificate bytes")
	if got, err := DecodeClusterTLSFile(base64.StdEncoding.EncodeToString(payload)); err != nil || string(got) != string(payload) {
		t.Fatalf("DecodeClusterTLSFile() = (%q, %v)", got, err)
	}
	if _, err := DecodeClusterTLSFile("not base64!"); err == nil {
		t.Fatal("invalid TLS payload encoding was accepted")
	}
}

func TestRemoveSecretValuePrunesEmptyParentsAndPreservesOtherSecrets(t *testing.T) {
	dir := t.TempDir()
	if err := SetSecretValue(dir, "backup.encryption.password", "encrypted-secret"); err != nil {
		t.Fatal(err)
	}
	if err := SetSecretValue(dir, "db.password", "database-secret"); err != nil {
		t.Fatal(err)
	}
	if err := RemoveSecretValue(dir, "backup.encryption.password"); err != nil {
		t.Fatal(err)
	}
	if _, found, err := GetSecretValue(dir, "backup.encryption.password"); err != nil || found {
		t.Fatalf("removed secret found=%v err=%v", found, err)
	}
	if value, found, err := GetSecretValue(dir, "db.password"); err != nil || !found || value != "database-secret" {
		t.Fatalf("other secret=(%q,%v,%v)", value, found, err)
	}
}

func TestEncryptSecretValueUsesVersionedCiphertext(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	ciphertext, err := EncryptSecretValue(key, "backup password")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ciphertext, "enc:v1:") || strings.Contains(ciphertext, "backup password") {
		t.Fatalf("encrypted secret = %q", ciphertext)
	}
	plaintext, err := DecryptSecretValue(key, ciphertext)
	if err != nil || plaintext != "backup password" {
		t.Fatalf("decrypted secret = %q, error=%v", plaintext, err)
	}
	wrongKey := make([]byte, 32)
	if _, err := DecryptSecretValue(wrongKey, ciphertext); err == nil {
		t.Fatal("decryption succeeded with the wrong key")
	}
}

func TestClusterRemovalPendingState(t *testing.T) {
	dir := t.TempDir()
	if ClusterRemovalPending(dir) {
		t.Fatal("missing cluster state reported pending removal")
	}
	path := filepath.Join(dir, "cluster-state")
	if err := os.WriteFile(path, []byte("removed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if !ClusterRemovalPending(dir) {
		t.Fatal("removed cluster state was not detected")
	}
	if err := os.WriteFile(path, []byte("active\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if ClusterRemovalPending(dir) {
		t.Fatal("active cluster state reported pending removal")
	}
}

func TestApplyClusterConfigurationWritesSharedSettingsAndPrivateFiles(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  address: 127.0.0.1\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte("server:\n  local_key: keep-me\n"), 0600); err != nil {
		t.Fatal(err)
	}
	tlsCert := []byte("certificate")
	err := ApplyClusterConfigurationWithFiles(dir,
		map[string]any{"driver": "postgres", "host": "db.internal"},
		map[string]any{"type": "valkey", "host": "cache.internal"},
		map[string]any{"server": map[string]any{"token": "shared-token"}},
		map[string][]byte{"db-ca.pem": tlsCert},
		map[string][]byte{"server.d/branding.yml": []byte("server:\n  branding: {}\n"), "server.d/app.yml": []byte("caslink: {}\n"), "assets/logo.svg": []byte("<svg></svg>")},
	)
	if err != nil {
		t.Fatalf("ApplyClusterConfiguration() error = %v", err)
	}
	var serverConfig struct {
		Server struct {
			Address  string `yaml:"address"`
			Port     int    `yaml:"port"`
			Database struct {
				Driver string `yaml:"driver"`
				Host   string `yaml:"host"`
			} `yaml:"database"`
			Cache struct {
				Type string `yaml:"type"`
				Host string `yaml:"host"`
			} `yaml:"cache"`
		} `yaml:"server"`
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &serverConfig); err != nil {
		t.Fatal(err)
	}
	if serverConfig.Server.Address != "127.0.0.1" || serverConfig.Server.Port != 8080 || serverConfig.Server.Database.Driver != "postgres" || serverConfig.Server.Database.Host != "db.internal" || serverConfig.Server.Cache.Type != "valkey" || serverConfig.Server.Cache.Host != "cache.internal" {
		t.Fatalf("cluster config did not preserve local settings and apply shared settings: %+v", serverConfig.Server)
	}
	var secrets struct {
		Server struct {
			LocalKey string `yaml:"local_key"`
			Token    string `yaml:"token"`
		} `yaml:"server"`
	}
	data, err = os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &secrets); err != nil {
		t.Fatal(err)
	}
	if secrets.Server.LocalKey != "keep-me" || secrets.Server.Token != "shared-token" {
		t.Fatalf("cluster secrets = %+v, want local and shared values", secrets.Server)
	}
	tlsPath := filepath.Join(dir, "ssl", "db-ca.pem")
	if data, err := os.ReadFile(tlsPath); err != nil || string(data) != string(tlsCert) {
		t.Fatalf("TLS file = %q, err=%v", data, err)
	}
	if info, err := os.Stat(tlsPath); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("TLS file mode = %v, err=%v; want 0600", info, err)
	}
	if data, err := os.ReadFile(filepath.Join(dir, "cluster-state")); err != nil || string(data) != "joined\n" {
		t.Fatalf("cluster-state = %q, err=%v", data, err)
	}
	for name, want := range map[string]string{"server.d/branding.yml": "server:\n  branding: {}\n", "server.d/app.yml": "caslink: {}\n", "assets/logo.svg": "<svg></svg>"} {
		if data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name))); err != nil || string(data) != want {
			t.Errorf("shared file %s = %q, err=%v", name, data, err)
		}
		if info, err := os.Stat(filepath.Join(dir, filepath.FromSlash(name))); err != nil || info.Mode().Perm() != 0600 {
			t.Errorf("shared file %s mode=%v err=%v; want 0600", name, info, err)
		}
	}
}

func TestApplyClusterConfigurationRejectsTLSPathTraversalBeforeWriting(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	original := []byte("server:\n  address: 127.0.0.1\n")
	if err := os.WriteFile(configPath, original, 0600); err != nil {
		t.Fatal(err)
	}
	err := ApplyClusterConfiguration(dir, map[string]any{"driver": "postgres"}, map[string]any{"type": "redis"}, nil, map[string][]byte{"../../outside": []byte("secret")})
	if err == nil {
		t.Fatal("ApplyClusterConfiguration() accepted a TLS path outside ssl/")
	}
	data, readErr := os.ReadFile(configPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(data) != string(original) {
		t.Fatalf("server.yml changed on rejected input: %q", data)
	}
}

func TestApplyClusterConfigurationRejectsSharedFilePathTraversal(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	original := []byte("server:\n  address: 127.0.0.1\n")
	if err := os.WriteFile(configPath, original, 0600); err != nil {
		t.Fatal(err)
	}
	err := ApplyClusterConfigurationWithFiles(dir, map[string]any{"driver": "postgres"}, map[string]any{"type": "redis"}, nil, nil, map[string][]byte{"assets/../../outside": []byte("secret")})
	if err == nil {
		t.Fatal("ApplyClusterConfigurationWithFiles() accepted an escaping asset path")
	}
	data, readErr := os.ReadFile(configPath)
	if readErr != nil || string(data) != string(original) {
		t.Fatalf("server.yml changed after rejected input: %q err=%v", data, readErr)
	}
}

func TestApplyStandaloneConfigurationWipesClusterSecrets(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  address: 127.0.0.1\n  cluster:\n    enabled: true\n  database:\n    driver: postgres\n  cache:\n    type: valkey\n"), 0600); err != nil {
		t.Fatal(err)
	}
	secretsPath := filepath.Join(dir, "secrets.yml")
	secretsYAML := []byte("server:\n  cluster:\n    joined: true\n  database:\n    password: db-secret\n  cache:\n    password: cache-secret\n  token: shared-token\n  metrics:\n    auth:\n      tokens:\n        metrics: token\n  security:\n    encryption_key: shared-key\n    encryption_key_version: 4\n  contact:\n    general:\n      email: admin@example.test\n      webhooks:\n        telegram:\n          secret: webhook-secret\n  local_secret: keep-me\napp_secrets:\n  installation_secret: shared\n")
	if err := os.WriteFile(secretsPath, secretsYAML, 0600); err != nil {
		t.Fatal(err)
	}
	if err := ApplyStandaloneConfiguration(dir); err != nil {
		t.Fatalf("ApplyStandaloneConfiguration() error = %v", err)
	}
	var serverConfig struct {
		Server struct {
			Address  string `yaml:"address"`
			Database struct {
				Driver string `yaml:"driver"`
			} `yaml:"database"`
			Cache struct {
				Type string `yaml:"type"`
			} `yaml:"cache"`
		} `yaml:"server"`
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &serverConfig); err != nil {
		t.Fatal(err)
	}
	if serverConfig.Server.Address != "127.0.0.1" || serverConfig.Server.Database.Driver != "sqlite" || serverConfig.Server.Cache.Type != "memory" {
		t.Fatalf("standalone server config = %+v", serverConfig.Server)
	}
	var serverRoot map[string]any
	if err := yaml.Unmarshal(data, &serverRoot); err != nil {
		t.Fatal(err)
	}
	if _, exists := serverRoot["server"].(map[string]any)["cluster"]; exists {
		t.Fatal("cluster settings remain after leaving cluster")
	}
	var secrets map[string]any
	data, err = os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &secrets); err != nil {
		t.Fatal(err)
	}
	if len(secrets) != 0 {
		t.Fatalf("shared secrets remain after leaving cluster: %#v", secrets)
	}
	if data, err := os.ReadFile(filepath.Join(dir, "cluster-state")); err != nil || string(data) != "removed\n" {
		t.Fatalf("cluster-state = %q, err=%v", data, err)
	}
}

func TestApplyStandaloneConfigurationWipesMalformedSecrets(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server:\n  database:\n    driver: postgres\n"), 0600); err != nil {
		t.Fatal(err)
	}
	secretsPath := filepath.Join(dir, "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte("server: ["), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ApplyStandaloneConfiguration(dir); err != nil {
		t.Fatalf("ApplyStandaloneConfiguration: %v", err)
	}
	data, err := os.ReadFile(secretsPath)
	if err != nil || string(data) != "{}\n" {
		t.Fatalf("wiped secrets = %q, err=%v", data, err)
	}
}

func TestApplyStandaloneConfigurationMarksRemovalBeforeConfigFailure(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server: ["), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte("server:\n  token: retained\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ApplyStandaloneConfiguration(dir); err == nil {
		t.Fatal("ApplyStandaloneConfiguration succeeded with malformed server.yml")
	}
	if !ClusterRemovalPending(dir) {
		t.Fatal("failed cleanup did not leave the node gated for rejoining")
	}
	data, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil || string(data) != "server:\n  token: retained\n" {
		t.Fatalf("secrets changed before standalone config succeeded: %q, err=%v", data, err)
	}
}
