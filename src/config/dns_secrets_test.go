package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
)

func TestDNSCredentialSecretsArePrivateAndReplaceable(t *testing.T) {
	dir := t.TempDir()
	if err := SetDNSCredentialSecrets(dir, map[string]string{"CF_DNS_API_TOKEN": "enc:v1:ciphertext"}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "secrets.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "CF_DNS_API_TOKEN: ciphertext") {
		t.Fatalf("credential value was not preserved as an encrypted value: %s", data)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml mode = %v, err = %v; want 0600", info.Mode().Perm(), err)
	}
	got, err := DNSCredentialSecrets(dir)
	if err != nil || got["CF_DNS_API_TOKEN"] != "enc:v1:ciphertext" {
		t.Fatalf("DNSCredentialSecrets() = %#v, %v", got, err)
	}
	if err := SetDNSCredentialSecrets(dir, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("empty secrets file remains: %v", err)
	}
}

func TestSetDNSCredentialSecretsRejectsInvalidNames(t *testing.T) {
	for _, name := range []string{"lowercase", "1BAD", "BAD-NAME", ""} {
		if err := SetDNSCredentialSecrets(t.TempDir(), map[string]string{name: "enc:v1:value"}); err == nil {
			t.Errorf("SetDNSCredentialSecrets accepted %q", name)
		}
	}
}

func TestMigrateDNSCredentialInputsEncryptsAndRemovesSourceValues(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, appcrypto.KeySize)
	cfg := DefaultConfig()
	cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(key)
	serverPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(serverPath, []byte("server:\n  ssl:\n    letsencrypt:\n      dns_provider: cloudflare\n      dns_credentials:\n        CF_DNS_API_TOKEN: plaintext-value\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := migrateDNSCredentialInputs(dir, []string{serverPath}, cfg); err != nil {
		t.Fatal(err)
	}
	serverData, err := os.ReadFile(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverData), "dns_credentials") || strings.Contains(string(serverData), "plaintext-value") {
		t.Fatalf("migrated credential remained in server.yml: %s", serverData)
	}
	stored, err := DNSCredentialSecrets(dir)
	if err != nil {
		t.Fatal(err)
	}
	value := stored["CF_DNS_API_TOKEN"]
	if !strings.HasPrefix(value, secretValueEncryptionPrefix) {
		t.Fatalf("stored credential is not encrypted: %q", value)
	}
	decoded, err := DecryptSecretValue(key, value)
	if err != nil || decoded != "plaintext-value" {
		t.Fatalf("decrypted credential = %q, %v", decoded, err)
	}
}
