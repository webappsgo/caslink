package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/backup"
	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/config"
)

func TestQueueBackupRestoreVerifiesAndSchedulesRestart(t *testing.T) {
	configSource := t.TempDir()
	dataSource := t.TempDir()
	backupDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configSource, "server.yml"), []byte("server:\n  mode: development\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(backupDir, "snapshot.tar.gz")
	secrets := map[string]backup.AppSecret{
		"installation_secret": {Value: "installation", Version: 1, UpdatedAt: "2026-12-01T00:00:00Z"},
		"cookie_signing_key":  {Value: "cookie", Version: 1, UpdatedAt: "2026-12-01T00:00:00Z"},
		"csrf_token_secret":   {Value: "csrf", Version: 1, UpdatedAt: "2026-12-01T00:00:00Z"},
	}
	if err := backup.RunBackup(configSource, dataSource, backupDir, archive, backup.Options{DiskThreshold: 100, AppSecrets: secrets}); err != nil {
		t.Fatal(err)
	}

	configTarget := t.TempDir()
	dataTarget := t.TempDir()
	srv := &Server{
		config:           &config.ServerConfig{Paths: config.ServerPaths{Backup: backupDir}},
		configDir:        configTarget,
		dataDir:          dataTarget,
		restartRequested: make(chan struct{}),
	}
	if err := srv.queueBackupRestore(context.Background(), filepath.Base(archive), "", ""); err != nil {
		t.Fatalf("queue verified restore: %v", err)
	}
	if !srv.restoreMaintenance.Load() || !srv.updateRestart.Load() {
		t.Fatal("queued restore did not activate maintenance and update restart")
	}
	select {
	case <-srv.restartRequested:
	default:
		t.Fatal("queued restore did not request a restart")
	}

	srv.restoreMu.Lock()
	restore := srv.pendingRestore
	srv.pendingRestore = nil
	srv.restoreMu.Unlock()
	if restore == nil {
		t.Fatal("queued restore callback is missing")
	}
	if err := restore(); err != nil {
		t.Fatalf("run queued restore: %v", err)
	}
	got, err := config.LoadServerConfigFromDir(configTarget)
	if err != nil || got.Server.Mode != "development" {
		t.Fatalf("restored mode = %q, error=%v", got.Server.Mode, err)
	}
}

func TestQueueEncryptedRestorePersistsNewScheduledPassword(t *testing.T) {
	configSource, dataSource, backupDir := t.TempDir(), t.TempDir(), t.TempDir()
	_, err := config.LoadServerConfigFromDir(configSource)
	if err != nil {
		t.Fatalf("create source config: %v", err)
	}
	archive := filepath.Join(backupDir, "encrypted.tar.gz.enc")
	secrets := map[string]backup.AppSecret{
		"installation_secret": {Value: "installation", Version: 1, UpdatedAt: "2026-12-01T00:00:00Z"},
		"cookie_signing_key":  {Value: "cookie", Version: 1, UpdatedAt: "2026-12-01T00:00:00Z"},
		"csrf_token_secret":   {Value: "csrf", Version: 1, UpdatedAt: "2026-12-01T00:00:00Z"},
	}
	if err := backup.RunBackup(configSource, dataSource, backupDir, archive, backup.Options{Password: "archive-password", AppSecrets: secrets, DiskThreshold: 100}); err != nil {
		t.Fatalf("create encrypted backup: %v", err)
	}
	configTarget, dataTarget := t.TempDir(), t.TempDir()
	srv := &Server{
		config:           &config.ServerConfig{Paths: config.ServerPaths{Backup: backupDir}},
		configDir:        configTarget,
		dataDir:          dataTarget,
		restartRequested: make(chan struct{}),
	}
	if err := srv.queueBackupRestore(context.Background(), filepath.Base(archive), "archive-password", "scheduled-password"); err != nil {
		t.Fatalf("queue encrypted restore: %v", err)
	}
	srv.restoreMu.Lock()
	restore := srv.pendingRestore
	srv.pendingRestore = nil
	srv.restoreMu.Unlock()
	if restore == nil {
		t.Fatal("queued restore callback is missing")
	}
	if err := restore(); err != nil {
		t.Fatalf("run encrypted restore: %v", err)
	}
	restoredCfg, err := config.LoadServerConfigFromDir(configTarget)
	if err != nil {
		t.Fatalf("load restored configuration: %v", err)
	}
	stored, found, err := config.GetSecretValue(configTarget, "backup.encryption.password")
	if err != nil || !found || !strings.HasPrefix(stored, "enc:v1:") {
		t.Fatalf("restored scheduled password stored=%t encrypted=%t err=%v", found, strings.HasPrefix(stored, "enc:v1:"), err)
	}
	key, err := appcrypto.DecodeKey(restoredCfg.Server.Security.EncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	password, err := config.DecryptSecretValue(key, stored)
	if err != nil || password != "scheduled-password" || !restoredCfg.Server.Backup.Encryption.Enabled {
		t.Fatalf("restored scheduled password enabled=%t err=%v", restoredCfg.Server.Backup.Encryption.Enabled, err)
	}
}

func TestQueueBackupRestoreRejectsUnverifiedArchive(t *testing.T) {
	backupDir := t.TempDir()
	archive := filepath.Join(backupDir, "invalid.tar.gz")
	if err := os.WriteFile(archive, []byte("not an archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		config:           &config.ServerConfig{Paths: config.ServerPaths{Backup: backupDir}},
		restartRequested: make(chan struct{}),
	}
	if err := srv.queueBackupRestore(context.Background(), filepath.Base(archive), "", ""); err == nil {
		t.Fatal("unverified archive was accepted")
	}
	if srv.restoreMaintenance.Load() || srv.updateRestart.Load() || srv.pendingRestore != nil {
		t.Fatal("unverified archive changed server lifecycle state")
	}
}
