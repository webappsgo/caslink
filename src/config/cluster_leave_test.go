package config

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"gopkg.in/yaml.v3"
)

func TestBuildStandaloneSecretsRekeysAndDropsRemoteCredentials(t *testing.T) {
	oldKey := bytes.Repeat([]byte{3}, appcrypto.KeySize)
	newKey := bytes.Repeat([]byte{7}, appcrypto.KeySize)
	oldEncoded := base64.StdEncoding.EncodeToString(oldKey)
	newEncoded := base64.StdEncoding.EncodeToString(newKey)
	oldCiphertext, err := EncryptSecretValue(oldKey, "local private value")
	if err != nil {
		t.Fatal(err)
	}
	current, err := yaml.Marshal(map[string]any{
		"security": map[string]any{"encryption_key": oldEncoded, "encryption_key_version": 9},
		"mail":     map[string]any{"password": oldCiphertext},
		"db":       map[string]any{"password": "enc:v1:remote-db"},
	})
	if err != nil {
		t.Fatal(err)
	}
	shared := map[string]any{
		"mail":   map[string]any{"shared_password": "shared private value"},
		"server": map[string]any{"cluster": map[string]any{"joined": true}},
		"cache":  map[string]any{"url": "redis://private"},
	}
	data, err := BuildStandaloneSecrets(current, shared, oldKey, newKey, newEncoded)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := yaml.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got["db"] != nil {
		t.Fatal("remote database credentials remained in standalone secrets")
	}
	server, _ := got["server"].(map[string]any)
	if server["cluster"] != nil || got["cache"] != nil {
		t.Fatal("cluster or remote cache credentials remained in standalone secrets")
	}
	security, _ := got["security"].(map[string]any)
	if security["encryption_key"] != newEncoded || security["encryption_key_version"] != 1 {
		t.Fatalf("standalone encryption key/version = %v/%v", security["encryption_key"], security["encryption_key_version"])
	}
	mail, _ := got["mail"].(map[string]any)
	for name, want := range map[string]string{"password": "local private value", "shared_password": "shared private value"} {
		stored, ok := mail[name].(string)
		if !ok {
			t.Fatalf("mail.%s has type %T", name, mail[name])
		}
		plain, err := DecryptSecretValue(newKey, stored)
		if err != nil || plain != want {
			t.Errorf("mail.%s = %q, err=%v", name, plain, err)
		}
		if _, err := DecryptSecretValue(oldKey, stored); err == nil {
			t.Errorf("mail.%s remained encrypted under the cluster key", name)
		}
	}
}

func TestApplyStandaloneConfigurationWithFilesInstallsStandaloneState(t *testing.T) {
	configDir, dataDir := t.TempDir(), t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  cluster:\n    joined: true\n  database:\n    driver: postgres\n  cache:\n    type: redis\n"), 0600); err != nil {
		t.Fatal(err)
	}
	encodedKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, appcrypto.KeySize))
	secrets, err := yaml.Marshal(map[string]any{"security": map[string]any{"encryption_key": encodedKey}})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"server.d/cluster.yml": []byte("notify:\n  disk_low:\n    threshold: 64\n"),
		"assets/brand.svg":     []byte("<svg/>"),
	}
	if err := ApplyStandaloneConfigurationWithFiles(configDir, dataDir, secrets, files); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadServerConfigFromDir(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Database.Driver != "sqlite" || cfg.Server.Cache.Type != "memory" {
		t.Fatalf("standalone configuration = database %q, cache %q", cfg.Server.Database.Driver, cfg.Server.Cache.Type)
	}
	configData, err := os.ReadFile(configPath)
	if err != nil || bytes.Contains(configData, []byte("\n  cluster:")) {
		t.Fatalf("standalone server configuration still has a cluster section: err=%v", err)
	}
	if !bytes.Contains(configData, []byte("threshold: 64")) {
		t.Fatal("shared cluster setting was not written into standalone server.yml")
	}
	for path, want := range map[string]string{
		filepath.Join(configDir, "cluster-state"):           "standalone\n",
		filepath.Join(configDir, "server.d", "cluster.yml"): "{}\n",
		filepath.Join(dataDir, "assets", "brand.svg"):       "<svg/>",
	} {
		data, err := os.ReadFile(path)
		if err != nil || string(data) != want {
			t.Errorf("file %s = %q, err=%v", path, data, err)
		}
	}
}
