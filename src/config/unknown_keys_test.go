package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestRemoveUnknownConfigKeysKeepsCommentsAndCreatesExactBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	original := []byte("# server settings\nserver:\n  # retain the listener comment\n  port: 8080 # keep the inline note\n  obsolete_option: remove-me\n")
	if err := os.WriteFile(path, original, 0644); err != nil {
		t.Fatal(err)
	}
	known := map[string]any{"server": map[string]any{"port": 80}}
	settings, removed := removeUnknownConfigKeys(path, original, known)
	if !reflect.DeepEqual(removed, []string{"server.obsolete_option"}) {
		t.Fatalf("removed keys = %v", removed)
	}
	server, ok := settings["server"].(map[string]any)
	if !ok || server["port"] != 8080 {
		t.Fatalf("settings = %#v", settings)
	}
	cleaned, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cleaned), "obsolete_option") {
		t.Fatalf("unknown key remains in rewritten config: %s", cleaned)
	}
	for _, comment := range []string{"# server settings", "# retain the listener comment", "# keep the inline note"} {
		if !strings.Contains(string(cleaned), comment) {
			t.Fatalf("cleaned config lost %q: %s", comment, cleaned)
		}
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if !reflect.DeepEqual(backup, original) {
		t.Fatalf("backup bytes differ from source: got %q, want %q", backup, original)
	}
	info, err := os.Stat(path + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("backup permissions = %04o, want 0600", info.Mode().Perm())
	}
}

func TestRemoveUnknownConfigKeysPreservesDeclaredDynamicEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	original := []byte("scheduler:\n  public_ip_refresh:\n    enabled: true\n  future_task:\n    enabled: true\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	known := map[string]any{"scheduler": map[string]any{"public_ip_refresh": map[string]any{"enabled": true}}}
	settings, removed := removeUnknownConfigKeys(path, original, known)
	if !reflect.DeepEqual(removed, []string{"scheduler.future_task"}) {
		t.Fatalf("removed keys = %v", removed)
	}
	tasks, ok := settings["scheduler"].(map[string]any)
	if !ok || tasks["public_ip_refresh"] == nil || tasks["future_task"] != nil {
		t.Fatalf("scheduler settings = %#v", settings["scheduler"])
	}
}

func TestRemoveUnknownConfigKeysPrunesUndeclaredWebhookTransports(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	original := []byte("contact:\n  admin:\n    webhooks:\n      telegram: https://example.test/hook\n      telegram_secret: signed-secret\n      mattermost: https://example.test/unknown\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	settings, removed := removeUnknownConfigKeys(path, original, nil)
	if !reflect.DeepEqual(removed, []string{"contact.admin.webhooks.mattermost"}) {
		t.Fatalf("removed keys = %v", removed)
	}
	contact := settings["contact"].(map[string]any)
	admin := contact["admin"].(map[string]any)
	webhooks := admin["webhooks"].(map[string]any)
	if webhooks["telegram"] == nil || webhooks["telegram_secret"] == nil || webhooks["mattermost"] != nil {
		t.Fatalf("webhook settings = %#v", webhooks)
	}
}

func TestRemoveUnknownConfigKeysPreservesProviderFieldsAndPrunesProviderExtras(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	original := []byte("auth:\n  oidc:\n    providers:\n      - name: example\n        issuer: https://id.example.test\n        obsolete_field: remove-me\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	known := map[string]any{"auth": map[string]any{"oidc": map[string]any{"providers": []any{}}}}
	settings, removed := removeUnknownConfigKeys(path, original, known)
	if !reflect.DeepEqual(removed, []string{"auth.oidc.providers.obsolete_field"}) {
		t.Fatalf("removed keys = %v", removed)
	}
	auth := settings["auth"].(map[string]any)
	oidc := auth["oidc"].(map[string]any)
	providers := oidc["providers"].([]any)
	provider := providers[0].(map[string]any)
	if provider["name"] != "example" || provider["issuer"] != "https://id.example.test" || provider["obsolete_field"] != nil {
		t.Fatalf("provider settings = %#v", provider)
	}
}

func TestRemoveUnknownConfigKeysPreservesClusterMembersAndPrunesExtras(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	original := []byte("db:\n  cluster:\n    postgres:\n      host: db.example.test\n      user: caslink\n      obsolete_field: remove-me\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	known := map[string]any{"db": map[string]any{"driver": "sqlite"}}
	settings, removed := removeUnknownConfigKeys(path, original, known)
	if !reflect.DeepEqual(removed, []string{"db.cluster.postgres.obsolete_field"}) {
		t.Fatalf("removed keys = %v", removed)
	}
	db := settings["db"].(map[string]any)
	cluster := db["cluster"].(map[string]any)
	postgres := cluster["postgres"].(map[string]any)
	if postgres["host"] != "db.example.test" || postgres["user"] != "caslink" || postgres["obsolete_field"] != nil {
		t.Fatalf("cluster member = %#v", postgres)
	}
}

func TestRemoveUnknownConfigKeysDoesNotWriteSymlinkedDropIn(t *testing.T) {
	root := t.TempDir()
	dropInDir := filepath.Join(root, "server.d")
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "managed.yml")
	original := []byte("server:\n  port: 8080\n  obsolete_option: retain-on-disk\n")
	if err := os.WriteFile(target, original, 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dropInDir, "20-managed.yml")
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("create drop-in symlink: %v", err)
	}
	known := map[string]any{"server": map[string]any{"port": 80}}
	settings, removed := removeUnknownConfigKeys(path, original, known)
	if !reflect.DeepEqual(removed, []string{"server.obsolete_option"}) {
		t.Fatalf("removed keys = %v", removed)
	}
	server, ok := settings["server"].(map[string]any)
	if !ok || server["port"] != 8080 {
		t.Fatalf("runtime settings = %#v", settings)
	}
	actual, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(actual, original) {
		t.Fatalf("symlink target was rewritten: got %q, want %q", actual, original)
	}
	if _, err := os.Lstat(target + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("symlink drop-in backup exists or could not be inspected: %v", err)
	}
}
