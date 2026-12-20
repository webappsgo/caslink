package app

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/webappsgo/caslink/src/backup"
	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/config"
)

func TestOfflineEncryptedRestoreStoresScheduledPassword(t *testing.T) {
	configSource, dataSource, backupDir := t.TempDir(), t.TempDir(), t.TempDir()
	if _, err := config.LoadServerConfigFromDir(configSource); err != nil {
		t.Fatalf("create source configuration: %v", err)
	}
	secrets := map[string]backup.AppSecret{
		"installation_secret": {Value: "installation", Version: 1, UpdatedAt: "2026-12-01T00:00:00Z"},
		"cookie_signing_key":  {Value: "cookie", Version: 1, UpdatedAt: "2026-12-01T00:00:00Z"},
		"csrf_token_secret":   {Value: "csrf", Version: 1, UpdatedAt: "2026-12-01T00:00:00Z"},
	}
	archive := filepath.Join(backupDir, "encrypted.tar.gz.enc")
	if err := backup.RunBackup(configSource, dataSource, backupDir, archive, backup.Options{Password: "archive-password", AppSecrets: secrets, DiskThreshold: 100}); err != nil {
		t.Fatalf("create encrypted backup: %v", err)
	}
	configTarget, dataTarget := t.TempDir(), t.TempDir()
	if err := runOfflineRestore(archive, configTarget, dataTarget, "archive-password", "scheduled-password", backup.RestoreLimits{}); err != nil {
		t.Fatalf("run offline encrypted restore: %v", err)
	}
	marker, pending, err := config.ReadSetupRecoveryMarker(configTarget)
	if err != nil || !pending || marker.Scope != "restore" {
		t.Fatalf("restored setup recovery marker=%+v pending=%v err=%v", marker, pending, err)
	}
	cfg, err := config.LoadServerConfigFromDir(configTarget)
	if err != nil {
		t.Fatalf("load restored configuration: %v", err)
	}
	stored, found, err := config.GetSecretValue(configTarget, "backup.encryption.password")
	if err != nil || !found || stored == "scheduled-password" {
		t.Fatalf("restored scheduled password found=%t stored-in-plaintext=%t err=%v", found, stored == "scheduled-password", err)
	}
	key, err := appcrypto.DecodeKey(cfg.Server.Security.EncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	password, err := config.DecryptSecretValue(key, stored)
	if err != nil || password != "scheduled-password" || !cfg.Server.Backup.Encryption.Enabled {
		t.Fatalf("restored password enabled=%t err=%v", cfg.Server.Backup.Encryption.Enabled, err)
	}
}

// TestExtractPasswordFlagSpaceForm verifies "--password <value>" is
// extracted and removed from the returned positional args.
func TestExtractPasswordFlagSpaceForm(t *testing.T) {
	pw, rest := extractPasswordFlag([]string{"backup.tar.gz.enc", "--password", "hunter2"})
	if pw != "hunter2" {
		t.Errorf("password = %q, want hunter2", pw)
	}
	if !reflect.DeepEqual(rest, []string{"backup.tar.gz.enc"}) {
		t.Errorf("rest = %v, want [backup.tar.gz.enc]", rest)
	}
}

func TestPersistMaintenanceModeWritesConfiguredModes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  port: 8443\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, selectedMode := range []string{"production", "development", "debug"} {
		if err := persistMaintenanceMode(dir, selectedMode); err != nil {
			t.Fatalf("persistMaintenanceMode(%q): %v", selectedMode, err)
		}
		cfg, err := config.LoadServerConfigFromDir(dir)
		if err != nil {
			t.Fatalf("LoadServerConfigFromDir after %q: %v", selectedMode, err)
		}
		if cfg.Server.Mode != selectedMode || cfg.Server.Port != 8443 {
			t.Fatalf("server settings after %q = mode %q, port %d", selectedMode, cfg.Server.Mode, cfg.Server.Port)
		}
	}
	if err := persistMaintenanceMode(dir, "invalid"); err == nil {
		t.Fatal("persistMaintenanceMode accepted an invalid mode")
	}
}

// TestExtractPasswordFlagEqualsForm verifies "--password=<value>" is
// extracted and removed from the returned positional args.
func TestExtractPasswordFlagEqualsForm(t *testing.T) {
	pw, rest := extractPasswordFlag([]string{"--password=hunter2", "backup.tar.gz.enc"})
	if pw != "hunter2" {
		t.Errorf("password = %q, want hunter2", pw)
	}
	if !reflect.DeepEqual(rest, []string{"backup.tar.gz.enc"}) {
		t.Errorf("rest = %v, want [backup.tar.gz.enc]", rest)
	}
}

// TestExtractPasswordFlagAbsent verifies no --password flag leaves the
// password empty and all args passed through as rest, in order.
func TestExtractPasswordFlagAbsent(t *testing.T) {
	pw, rest := extractPasswordFlag([]string{"backup.tar.gz.enc", "extra"})
	if pw != "" {
		t.Errorf("password = %q, want empty", pw)
	}
	if !reflect.DeepEqual(rest, []string{"backup.tar.gz.enc", "extra"}) {
		t.Errorf("rest = %v, want [backup.tar.gz.enc extra]", rest)
	}
}

// TestExtractPasswordFlagTrailingWithoutValue verifies a trailing
// "--password" with no following value does not panic and yields an empty
// password with no positional entry for the flag itself.
func TestExtractPasswordFlagTrailingWithoutValue(t *testing.T) {
	pw, rest := extractPasswordFlag([]string{"backup.tar.gz.enc", "--password"})
	if pw != "" {
		t.Errorf("password = %q, want empty", pw)
	}
	if !reflect.DeepEqual(rest, []string{"backup.tar.gz.enc"}) {
		t.Errorf("rest = %v, want [backup.tar.gz.enc]", rest)
	}
}

// TestExtractPasswordFlagEmpty verifies an empty args slice returns empty
// password and nil rest.
func TestExtractPasswordFlagEmpty(t *testing.T) {
	pw, rest := extractPasswordFlag(nil)
	if pw != "" {
		t.Errorf("password = %q, want empty", pw)
	}
	if rest != nil {
		t.Errorf("rest = %v, want nil", rest)
	}
}

func TestExtractBackupModifiersPreservesDestinationAndOrder(t *testing.T) {
	rest, includeSSL, includeData := extractBackupModifiers([]string{"archive.tar.gz", "--include-ssl", "--include-data"})
	if !includeSSL || !includeData || !reflect.DeepEqual(rest, []string{"archive.tar.gz"}) {
		t.Fatalf("backup modifiers = (%v, %t, %t)", rest, includeSSL, includeData)
	}
}

// TestPromptBackupPasswordNonTerminalReadsFullLine verifies that when stdin
// is not a terminal (e.g. a redirected pipe/file, as in this test), the
// fallback path reads a full line — including embedded spaces — rather than
// truncating at the first whitespace, and strips the trailing newline.
func TestPromptBackupPasswordNonTerminalReadsFullLine(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe() error: %v", err)
	}
	defer func() {
		if err := r.Close(); err != nil {
			t.Errorf("close pipe reader: %v", err)
		}
	}()

	if _, err := w.WriteString("correct horse battery staple\n"); err != nil {
		t.Fatalf("write to pipe failed: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close pipe writer: %v", err)
	}

	origStdin := os.Stdin
	os.Stdin = r
	defer func() { os.Stdin = origStdin }()

	got := promptBackupPassword("Password: ")
	if got != "correct horse battery staple" {
		t.Errorf("promptBackupPassword() = %q, want %q", got, "correct horse battery staple")
	}
}
