package service

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/config"
)

func TestSetBootstrapSecretCreatesNestedMaps(t *testing.T) {
	root := map[string]any{"server": "not-a-map"}
	setBootstrapSecret(root, "security.encryption_key_version", 7)
	want := map[string]any{"server": "not-a-map", "security": map[string]any{"encryption_key_version": 7}}
	if !reflect.DeepEqual(root, want) {
		t.Fatalf("setBootstrapSecret() = %#v, want %#v", root, want)
	}
}

func TestSharedSecretsUsesEncryptedDatabaseSnapshot(t *testing.T) {
	svc := newClusterTestStore(t)
	if _, err := svc.store.ServerDB.Exec(`CREATE TABLE srv_secrets (key TEXT PRIMARY KEY,value_enc TEXT NOT NULL,version BIGINT NOT NULL DEFAULT 1,updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,updated_by TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	encodedKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := crypto.DecodeKey(encodedKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"server.operator_token":           "shared-token",
		"server.paths.data":               "/node-local/data",
		"contact.abuse.email":             "local@example.test",
		"security.encryption_key":         encodedKey,
		"contact.abuse.webhooks.telegram": "https://hooks.example.test",
	} {
		serialized, err := yaml.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		ciphertext, err := config.EncryptSecretValue(key, string(serialized))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.store.ServerDB.Exec(`INSERT INTO srv_secrets(key,value_enc,version,updated_by) VALUES(?,?,1,'node-test')`, name, ciphertext); err != nil {
			t.Fatal(err)
		}
	}
	shared, err := svc.sharedSecrets(context.Background(), encodedKey)
	if err != nil {
		t.Fatalf("sharedSecrets() error = %v", err)
	}
	if got := shared["server"].(map[string]any)["operator_token"]; got != "shared-token" {
		t.Fatalf("shared token = %#v", got)
	}
	if got := shared["server"].(map[string]any)["paths"].(map[string]any)["data"]; got != "/node-local/data" {
		t.Fatalf("shared path secret = %#v", got)
	}
	if _, exists := shared["server"].(map[string]any)["security"]; exists {
		t.Fatalf("encryption key leaked into bootstrap secrets: %#v", shared["server"])
	}
}

func TestSharedAppSecretsReadsAllSharedRows(t *testing.T) {
	svc := newClusterTestStore(t)
	for name, value := range map[string]string{
		"installation_secret": "secret-value",
		"cookie_signing_key":  "cookie-value",
	} {
		if _, err := svc.store.ServerDB.Exec(`INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,1,?)`, name, value, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
	}
	got, err := svc.sharedAppSecrets(t.Context())
	if err != nil {
		t.Fatalf("sharedAppSecrets() error = %v", err)
	}
	if !reflect.DeepEqual(got, map[string]string{"installation_secret": "secret-value", "cookie_signing_key": "cookie-value"}) {
		t.Fatalf("sharedAppSecrets() = %#v", got)
	}
}

func TestCollectConnectionTLSFilesReadsUniqueFilesAndRejectsEscape(t *testing.T) {
	dir := t.TempDir()
	sslDir := filepath.Join(dir, "ssl")
	if err := os.Mkdir(sslDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"ca.pem": "ca-data", "client.pem": "client-data"} {
		if err := os.WriteFile(filepath.Join(sslDir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := collectConnectionTLSFiles(dir, config.DatabaseConfig{SSLCA: "ca.pem", SSLCert: "client.pem"}, config.CacheConfig{TLSCert: "client.pem"})
	if err != nil {
		t.Fatalf("collectConnectionTLSFiles() error = %v", err)
	}
	if len(files) != 2 || string(mustDecode(t, files["ca.pem"])) != "ca-data" || string(mustDecode(t, files["client.pem"])) != "client-data" {
		t.Fatalf("unexpected TLS payload: %#v", files)
	}
	outside := filepath.Join(t.TempDir(), "outside.pem")
	if err := os.WriteFile(outside, []byte("private"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(sslDir, "escape.pem")); err != nil {
		t.Fatal(err)
	}
	if _, err := collectConnectionTLSFiles(dir, config.DatabaseConfig{SSLKey: "escape.pem"}, config.CacheConfig{}); err == nil || !strings.Contains(err.Error(), "must stay inside") {
		t.Fatalf("collectConnectionTLSFiles() escape error = %v", err)
	}
}

func TestCollectConnectionTLSFilesRejectsMissingAndMissingSSLDirectory(t *testing.T) {
	dir := t.TempDir()
	if _, err := collectConnectionTLSFiles(dir, config.DatabaseConfig{}, config.CacheConfig{}); err != nil {
		t.Fatalf("collectConnectionTLSFiles(no files) error = %v", err)
	}
	if _, err := collectConnectionTLSFiles(dir, config.DatabaseConfig{SSLCA: "missing.pem"}, config.CacheConfig{}); err == nil {
		t.Fatal("collectConnectionTLSFiles() accepted a missing ssl directory")
	}
	sslDir := filepath.Join(dir, "ssl")
	if err := os.Mkdir(sslDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := collectConnectionTLSFiles(dir, config.DatabaseConfig{SSLCA: "missing.pem"}, config.CacheConfig{}); err == nil {
		t.Fatal("collectConnectionTLSFiles() accepted a missing TLS file")
	}
}

func TestClusterBootstrapEncryptionRoundTripAndErrors(t *testing.T) {
	key := clusterJoinKey("node_secret")
	encoded := encryptClusterValue(key, []byte("shared credential"), "cluster-1", "node.example.com", "database.password_encrypted")
	plain, err := DecryptClusterValue("node_secret", encoded, "cluster-1", "node.example.com", "database.password_encrypted")
	if err != nil || string(plain) != "shared credential" {
		t.Fatalf("DecryptClusterValue() = %q, %v", plain, err)
	}
	if _, err := DecryptClusterValue("wrong_secret", encoded, "cluster-1", "node.example.com", "database.password_encrypted"); err == nil {
		t.Fatal("DecryptClusterValue() accepted the wrong token")
	}
	for _, binding := range []struct{ clusterID, hostname, field string }{
		{"cluster-2", "node.example.com", "database.password_encrypted"},
		{"cluster-1", "other.example.com", "database.password_encrypted"},
		{"cluster-1", "node.example.com", "cache.password_encrypted"},
	} {
		if _, err := DecryptClusterValue("node_secret", encoded, binding.clusterID, binding.hostname, binding.field); err == nil {
			t.Errorf("DecryptClusterValue() accepted modified binding %#v", binding)
		}
	}
	for _, invalid := range []string{"!", base64.StdEncoding.EncodeToString([]byte("short"))} {
		if _, err := DecryptClusterValue("node_secret", invalid, "cluster-1", "node.example.com", "database.password_encrypted"); err == nil {
			t.Fatalf("DecryptClusterValue(%q) succeeded", invalid)
		}
	}
}

func TestEnsureClusterIDValidationAndPersistence(t *testing.T) {
	if _, err := (*ClusterService)(nil).EnsureClusterID(t.Context()); err == nil {
		t.Fatal("nil cluster service unexpectedly returned an ID")
	}
	svc := newClusterTestStore(t)
	if _, err := svc.store.ServerDB.Exec(`CREATE TABLE IF NOT EXISTS srv_cluster_state (key TEXT NOT NULL,node_id TEXT NOT NULL DEFAULT '',value TEXT NOT NULL,updated_at DATETIME NOT NULL,PRIMARY KEY(key,node_id))`); err != nil {
		t.Fatal(err)
	}
	first, err := svc.EnsureClusterID(t.Context())
	if err != nil || len(first) != len("cluster_")+12 || !strings.HasPrefix(first, "cluster_") {
		t.Fatalf("EnsureClusterID() = %q, %v", first, err)
	}
	second, err := svc.EnsureClusterID(t.Context())
	if err != nil || second != first {
		t.Fatalf("EnsureClusterID() second call = %q, %v; want %q", second, err, first)
	}
}

func mustDecode(t *testing.T, encoded string) []byte {
	t.Helper()
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode base64 payload: %v", err)
	}
	return decoded
}
