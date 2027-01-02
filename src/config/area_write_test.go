package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestSetDropInValuePreservesSiblingSettingsAndLoads(t *testing.T) {
	dir := t.TempDir()
	areaDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(areaDir, 0755); err != nil {
		t.Fatal(err)
	}
	pagePath := filepath.Join(areaDir, "pages.yml")
	if err := os.WriteFile(pagePath, []byte("page:\n  contact:\n    enabled: true\n  help:\n    mcp: project MCP content\n"), 0600); err != nil {
		t.Fatal(err)
	}
	content := "# Welcome\n\nUse the Caslink URL tools.\n"
	if err := SetDropInValue(dir, "pages.yml", []string{"page", "help", "content"}, content); err != nil {
		t.Fatalf("SetDropInValue: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"content: |", "# Welcome"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("server.yml missing saved value %q:\n%s", want, data)
		}
	}
	areaData, err := os.ReadFile(pagePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(areaData), "enabled: true") || !strings.Contains(string(areaData), "mcp: project MCP content") {
		t.Fatalf("source drop-in siblings changed unexpectedly:\n%s", areaData)
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Pages.Help.Content != content || cfg.Server.Pages.Help.MCP != "project MCP content" || !cfg.Server.Pages.Contact.Enabled {
		t.Fatalf("loaded help/contact settings = %+v / %+v", cfg.Server.Pages.Help, cfg.Server.Pages.Contact)
	}
	if info, err := os.Stat(pagePath); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("area file permissions = %v, %v; want 0600", info, err)
	}
}

func TestSetDropInValueRejectsUnsafePaths(t *testing.T) {
	dir := t.TempDir()
	for _, filename := range []string{"../pages.yml", ".hidden.yml", "pages.json"} {
		if err := SetDropInValue(dir, filename, []string{"server", "pages"}, true); err == nil {
			t.Errorf("SetDropInValue accepted unsafe filename %q", filename)
		}
	}
	if err := SetDropInValue(dir, "pages.yml", []string{"server", "..", "pages"}, true); err == nil {
		t.Fatal("SetDropInValue accepted an unsafe key")
	}
}

func TestSetDropInValuesWritesMultipleSettingsTogether(t *testing.T) {
	dir := t.TempDir()
	if err := SetDropInValues(dir, "notifications.yml", map[string]any{
		"notify.email.smtp.host":     "smtp.example.test",
		"notify.email.smtp.port":     587,
		"notify.email.smtp.user":     "mailer",
		"notify.email.smtp.tls.mode": "starttls",
		"notify.email.from.address":  "mailer@example.test",
	}); err != nil {
		t.Fatalf("SetDropInValues: %v", err)
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("LoadServerConfigFromDir: %v", err)
	}
	got := cfg.Server.Notifications.Email
	if got.SMTP.Host != "smtp.example.test" || got.SMTP.Port != 587 || got.SMTP.Username != "mailer" || got.SMTP.TLS != "starttls" || got.From.Email != "mailer@example.test" {
		t.Fatalf("loaded email settings = %+v", got)
	}
	data, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, expected := range []string{"notify:", "email:", "address: mailer@example.test", "user: mailer", "tls:", "mode: starttls"} {
		if !strings.Contains(text, expected) {
			t.Errorf("canonical drop-in missing %q:\n%s", expected, text)
		}
	}
	if strings.Contains(text, "server:") || strings.Contains(text, "username:") || strings.Contains(text, "email: mailer@example.test") {
		t.Fatalf("drop-in retained a noncanonical email key:\n%s", text)
	}
}

func TestSetServerValuePreservesNodeSettingsAndSecuresFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte(serverConfigHeader+"server:\n  port: 8443\n  address: 127.0.0.1\n"), 0640); err != nil {
		t.Fatal(err)
	}
	if err := SetServerValue(dir, []string{"server", "mode"}, "debug"); err != nil {
		t.Fatalf("SetServerValue: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{serverConfigHeader, "port: 8443", "address: 127.0.0.1", "mode: debug"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("server.yml does not contain %q:\n%s", want, data)
		}
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("server.yml permissions = %v, %v; want 0600", info, err)
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("LoadServerConfigFromDir: %v", err)
	}
	if cfg.Server.Mode != "debug" || cfg.Server.Port != 8443 || cfg.Server.Address != "127.0.0.1" {
		t.Fatalf("loaded server settings = %+v", cfg.Server)
	}
}

func TestSetConfigValuesWritesTLSSettingsAtRoot(t *testing.T) {
	dir := t.TempDir()
	if err := SetConfigValues(dir, map[string]any{"ssl.enabled": true, "ssl.letsencrypt.email": "admin@example.test"}); err != nil {
		t.Fatalf("SetConfigValues: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	if _, ok := configPathValue(root, "ssl.enabled"); !ok {
		t.Fatalf("root ssl.enabled missing from saved config: %s", data)
	}
	if _, ok := configPathValue(root, "server.ssl.enabled"); ok {
		t.Fatalf("TLS settings were saved under server.ssl: %s", data)
	}
}

func TestConfigValueSourceReportsUserDropInWithoutHostPath(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "server.d"), 0o700); err != nil {
		t.Fatalf("create server.d: %v", err)
	}
	path := filepath.Join(dir, "server.d", "users.yml")
	if err := os.WriteFile(path, []byte("user:\n  reserved_names: [brand-name]\n"), 0o600); err != nil {
		t.Fatalf("write user settings drop-in: %v", err)
	}
	source, err := ConfigValueSource(dir, "user.reserved_names")
	if err != nil {
		t.Fatalf("ConfigValueSource: %v", err)
	}
	if source != "server.d/users.yml" {
		t.Fatalf("configuration source = %q, want server.d/users.yml", source)
	}
}

func TestSetServerValueRejectsUnsafeFileAndKey(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink(filepath.Join(dir, "target.yml"), filepath.Join(dir, "server.yml")); err != nil {
		t.Fatal(err)
	}
	if err := SetServerValue(dir, []string{"server", "mode"}, "debug"); err == nil {
		t.Fatal("SetServerValue accepted a symlink server.yml")
	}
	if err := SetServerValue(t.TempDir(), []string{"server", "../mode"}, "debug"); err == nil {
		t.Fatal("SetServerValue accepted an unsafe key")
	}
}

func TestSetConfigValuesRejectsStagedSAMLPrivateKey(t *testing.T) {
	err := SetConfigValues(t.TempDir(), map[string]any{
		"auth.saml.providers[].sp_private_key_pem_next": "private-key",
	})
	if err == nil || !strings.Contains(err.Error(), "must be stored in secrets.yml") {
		t.Fatalf("SetConfigValues error = %v, want staged SAML key credential rejection", err)
	}
}

func TestDeleteDropInValueRemovesEntryAndPreservesSiblings(t *testing.T) {
	dir := t.TempDir()
	areaDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(areaDir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(areaDir, "branding.yml")
	if err := os.WriteFile(path, []byte("branding:\n  title: Caslink\n  content:\n    about:\n      format: md\n      body: About text\n    privacy:\n      format: md\n      body: Privacy text\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := DeleteDropInValue(dir, "branding.yml", []string{"branding", "content", "about"}); err != nil {
		t.Fatalf("DeleteDropInValue: %v", err)
	}
	cfg, err := LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Branding.Title != "Caslink" || cfg.Server.Branding.Content.About.Body != nil || cfg.Server.Branding.Content.Privacy.Body != "Privacy text" {
		t.Fatalf("reset did not preserve sibling settings: %+v", cfg.Server.Branding)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("area file permissions = %v, %v; want 0600", info, err)
	}
}

func TestDeleteDropInValueRemovesEmptyAreaFile(t *testing.T) {
	dir := t.TempDir()
	areaDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(areaDir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(areaDir, "branding.yml")
	if err := os.WriteFile(path, []byte("server:\n  branding:\n    content:\n      about:\n        format: md\n        body: About text\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := DeleteDropInValue(dir, "branding.yml", []string{"server", "branding", "content", "about"}); err != nil {
		t.Fatalf("DeleteDropInValue: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("empty area file still exists; stat error = %v", err)
	}
}

func TestApplySecretsSnapshotPreservesLocalKeyAndComments(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.yml")
	contents := "# preserve this comment\nsecurity:\n  encryption_key: local-key\nserver:\n  operator_token: old-token\n  stale: remove-me\n  local_only: keep-me\n"
	if err := os.WriteFile(path, []byte(contents), 0640); err != nil {
		t.Fatal(err)
	}
	if err := ApplySecretsSnapshot(dir, map[string]any{"server.operator_token": "new-token"}, []string{"server.operator_token", "server.stale"}); err != nil {
		t.Fatalf("ApplySecretsSnapshot: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"# preserve this comment", "encryption_key: local-key", "local_only: keep-me", "operator_token: new-token"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("secrets file missing %q:\n%s", want, data)
		}
	}
	if strings.Contains(string(data), "remove-me") {
		t.Fatalf("removed shared secret remains:\n%s", data)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("secrets file mode = %v, %v; want 0600", info, err)
	}
}
