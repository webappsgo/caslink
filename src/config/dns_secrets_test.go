package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
