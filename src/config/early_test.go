package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPeekStartupConfigUsesOrderedAllowlistedSettings(t *testing.T) {
	configDir := t.TempDir()
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(dropInDir, 0o700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"server.yml":               "server:\n  port: \"8080,8443\"\n  address: 127.0.0.1\n  daemonize: true\n  pidfile: true\n  database: invalid-but-not-read\n",
		"server.d/10-listener.yml": "server:\n  port: 8090\n",
		"server.d/15-invalid.yml":  "server:\n  address: [\n",
		"server.d/20-runtime.yml":  "server:\n  address: \"::1\"\n  pidfile: false\n",
		"server.d/.hidden.yml":     "server:\n  port: 9000\n",
		"secrets.yml":              "not: [valid YAML",
	}
	for name, content := range files {
		path := filepath.Join(configDir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	peek := PeekStartupConfig(configDir)
	if !peek.PortSet || peek.Port != "8090" {
		t.Fatalf("port peek = (%q, %t), want (8090, true)", peek.Port, peek.PortSet)
	}
	if peek.Address != "::1" || !peek.Daemonize || peek.PIDFile {
		t.Fatalf("peek = %+v", peek)
	}
}

func TestPeekStartupConfigKeepsDefaultsWhenFilesAreMissingOrInvalid(t *testing.T) {
	peek := PeekStartupConfig(filepath.Join(t.TempDir(), "missing"))
	if peek.PortSet || peek.Port != "" || peek.Address != "[::]" || peek.Daemonize || !peek.PIDFile {
		t.Fatalf("default peek = %+v", peek)
	}

	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	peek = PeekStartupConfig(configDir)
	if peek.PortSet || peek.Address != "[::]" || peek.Daemonize || !peek.PIDFile {
		t.Fatalf("invalid-file peek = %+v", peek)
	}
}

func TestPeekAuditLogGroupReadsMergedFileLayersAndFallsBackForInvalidValue(t *testing.T) {
	configDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(configDir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("log:\n  audit:\n    group: base-readers\n    file: audit-main.log\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	areaPath := filepath.Join(configDir, "server.d", "logs.yml")
	if err := os.WriteFile(areaPath, []byte("log:\n  audit:\n    group: ' audit-readers '\n    file: audit-override.log\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if group, filename := PeekAuditLogSettings(configDir); group != "audit-readers" || filename != "audit-override.log" {
		t.Fatalf("PeekAuditLogSettings() = (%q, %q), want (audit-readers, audit-override.log)", group, filename)
	}
	if err := os.WriteFile(areaPath, []byte("log:\n  audit:\n    group: [invalid]\n    file: ../escape.log\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if group, filename := PeekAuditLogSettings(configDir); group != "base-readers" || filename != "audit.log" {
		t.Fatalf("PeekAuditLogSettings() malformed override = (%q, %q), want (base-readers, audit.log)", group, filename)
	}
}
