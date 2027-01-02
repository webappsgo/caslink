package logger

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/config"
)

func TestAuditRotationUsesUTCTriggersAndPreservesAnchor(t *testing.T) {
	dir := t.TempDir()
	appLogger, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer appLogger.Close()
	appLogger.ConfigureAudit(AuditConfig{Enabled: true, Events: map[string]bool{"server": true}, Rotate: "daily", Keep: "0"})
	if _, err := appLogger.AppendAudit(AuditEvent{Event: "server.started", Result: "success"}); err != nil {
		t.Fatal(err)
	}
	first := strings.TrimSuffix(readFile(t, filepath.Join(dir, "audit.log")), "\n")
	firstHash := hashAuditLine([]byte(first))
	old := time.Now().UTC().Add(-48 * time.Hour)
	if err := os.Chtimes(filepath.Join(dir, "audit.log"), old, old); err != nil {
		t.Fatal(err)
	}
	if err := appLogger.RotateAudit(); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(readFile(t, filepath.Join(dir, "audit.anchor"))); got != firstHash {
		t.Fatalf("anchor after rotation = %q, want %q", got, firstHash)
	}
	if got := readFile(t, filepath.Join(dir, "audit.log")); got != "" {
		t.Fatalf("new audit log should start empty, got %q", got)
	}
	if _, err := appLogger.AppendAudit(AuditEvent{Event: "server.ready", Result: "success"}); err != nil {
		t.Fatal(err)
	}
	var next AuditEvent
	if err := json.Unmarshal([]byte(strings.TrimSpace(readFile(t, filepath.Join(dir, "audit.log")))), &next); err != nil {
		t.Fatal(err)
	}
	if next.Prev != firstHash {
		t.Fatalf("first post-rotation prev = %q, want %q", next.Prev, firstHash)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), "rotating") {
			t.Fatalf("expired audit archive was retained: %s", entry.Name())
		}
	}
}

func TestAuditFileModeSurvivesReopenAndRotation(t *testing.T) {
	dir := t.TempDir()
	appLogger, err := NewWithAuditFileMode(dir, false, 0640)
	if err != nil {
		t.Fatal(err)
	}
	defer appLogger.Close()
	assertAuditMode := func() {
		t.Helper()
		info, err := os.Stat(filepath.Join(dir, "audit.log"))
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0640 {
			t.Fatalf("audit.log mode = %04o, want 0640", got)
		}
	}
	assertAuditMode()
	if _, err := appLogger.AppendAudit(AuditEvent{Event: "server.started", Result: "success"}); err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-48 * time.Hour)
	if err := os.Chtimes(filepath.Join(dir, "audit.log"), old, old); err != nil {
		t.Fatal(err)
	}
	appLogger.ConfigureAudit(AuditConfig{Enabled: true, Events: map[string]bool{"server": true}, Rotate: "daily", Keep: "forever"})
	if err := appLogger.RotateAudit(); err != nil {
		t.Fatal(err)
	}
	assertAuditMode()
	if err := appLogger.Reopen(); err != nil {
		t.Fatal(err)
	}
	assertAuditMode()
}

func TestConfiguredAuditFilenameUsesItsOwnChainAndRotationFiles(t *testing.T) {
	dir := t.TempDir()
	const filename = "security-audit.log"
	appLogger, err := NewWithAuditFileModeAndName(dir, false, 0600, filename)
	if err != nil {
		t.Fatal(err)
	}
	defer appLogger.Close()
	appLogger.ConfigureAudit(AuditConfig{Enabled: true, Events: map[string]bool{"server": true}, Rotate: "daily", Keep: "forever"})
	if _, err := appLogger.AppendAudit(AuditEvent{Event: "server.started", Result: "success"}); err != nil {
		t.Fatal(err)
	}
	first := strings.TrimSuffix(readFile(t, filepath.Join(dir, filename)), "\n")
	firstHash := hashAuditLine([]byte(first))
	old := time.Now().UTC().Add(-48 * time.Hour)
	if err := os.Chtimes(filepath.Join(dir, filename), old, old); err != nil {
		t.Fatal(err)
	}
	if err := appLogger.RotateAudit(); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(readFile(t, filepath.Join(dir, "security-audit.anchor"))); got != firstHash {
		t.Fatalf("configured audit anchor = %q, want %q", got, firstHash)
	}
	if err := appLogger.Reopen(); err != nil {
		t.Fatal(err)
	}
	if _, err := appLogger.AppendAudit(AuditEvent{Event: "server.ready", Result: "success"}); err != nil {
		t.Fatal(err)
	}
	var next AuditEvent
	if err := json.Unmarshal([]byte(strings.TrimSpace(readFile(t, filepath.Join(dir, filename)))), &next); err != nil {
		t.Fatal(err)
	}
	if next.Prev != firstHash {
		t.Fatalf("first post-rotation prev = %q, want %q", next.Prev, firstHash)
	}
	if _, err := os.Stat(filepath.Join(dir, "audit.log")); !os.IsNotExist(err) {
		t.Fatalf("default audit.log should not be created for a configured filename: %v", err)
	}
	if _, err := NewWithAuditFileModeAndName(dir, false, 0600, "../escape.log"); err == nil {
		t.Fatal("path traversal audit filename was accepted")
	}
}

func TestAuditSizeRotationCompressesAndKeepsChain(t *testing.T) {
	dir := t.TempDir()
	appLogger, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer appLogger.Close()
	appLogger.ConfigureAudit(AuditConfig{Enabled: true, Events: map[string]bool{"server": true}, Rotate: "1MB", Keep: "forever", Compress: true})
	if _, err := appLogger.AppendAudit(AuditEvent{Event: "server.started", Details: map[string]any{"payload": strings.Repeat("x", 1024*1024)}, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	first := strings.TrimSuffix(readFile(t, filepath.Join(dir, "audit.log")), "\n")
	firstHash := hashAuditLine([]byte(first))
	if _, err := appLogger.AppendAudit(AuditEvent{Event: "server.ready", Result: "success"}); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Join(dir, "audit"))
	if err != nil {
		t.Fatal(err)
	}
	var archive string
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "audit.log.") && strings.HasSuffix(entry.Name(), ".gz") {
			archive = filepath.Join(dir, "audit", entry.Name())
		}
	}
	if archive == "" {
		t.Fatal("size trigger did not create a compressed archive")
	}
	compressed, err := os.Open(archive)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(compressed)
	if err != nil {
		t.Fatal(err)
	}
	archived, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(archived), "server.started") {
		t.Fatal("compressed archive omitted the first audit event")
	}
	var next AuditEvent
	if err := json.Unmarshal([]byte(strings.TrimSpace(readFile(t, filepath.Join(dir, "audit.log")))), &next); err != nil {
		t.Fatal(err)
	}
	if next.Prev != firstHash {
		t.Fatalf("size-rotation prev = %q, want %q", next.Prev, firstHash)
	}
}

func TestComplianceRaisesAuditRetentionToMinimumAge(t *testing.T) {
	dir := t.TempDir()
	appLogger, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer appLogger.Close()
	appLogger.ConfigureAudit(AuditConfig{Enabled: true, Keep: "0", Compliance: config.ComplianceConfig{HIPAA: true}})
	appLogger.mu.Lock()
	retention := appLogger.auditConfig.Keep
	appLogger.mu.Unlock()
	if retention != "6y" {
		t.Fatalf("HIPAA audit retention = %q, want 6y", retention)
	}
}
