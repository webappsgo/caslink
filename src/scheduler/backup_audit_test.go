package scheduler

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/backup"
	"github.com/webappsgo/caslink/src/server/service"
)

func TestBackupFailureAuditActions(t *testing.T) {
	s := newTestScheduler(t)
	s.SetAuditService(service.NewAuditService(s.store))

	s.recordBackupFailure(context.Background(), errors.New("archive write failed"))
	s.recordBackupFailure(context.Background(), errors.New("verification failed: checksum mismatch"))
	s.recordBackupFailure(context.Background(), backup.ErrSkippedDiskFull)

	want := map[string]int{"backup.failed": 2, "backup.verification_failed": 1, "backup.skipped_disk_full": 1}
	for action, expected := range want {
		var count int
		if err := s.store.ServerDB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action=?`, action).Scan(&count); err != nil {
			t.Fatalf("count %s audit events: %v", action, err)
		}
		if count != expected {
			t.Errorf("%s audit events = %d, want %d", action, count, expected)
		}
	}
}

func TestBackupRetentionAuditListsRemovedArchives(t *testing.T) {
	s := newTestScheduler(t)
	s.SetAuditService(service.NewAuditService(s.store))
	s.backupDir = t.TempDir()
	archive := filepath.Join(s.backupDir, "caslink_backup_2000-01-01.tar.gz")
	if err := os.WriteFile(archive, []byte("archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := snapshotBackupArchives(s.backupDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(archive); err != nil {
		t.Fatal(err)
	}
	s.auditBackupRetention(context.Background(), before)

	var action, details string
	if err := s.store.ServerDB.QueryRow(`SELECT action, details FROM audit_log WHERE action='backup.retention_cleanup'`).Scan(&action, &details); err != nil {
		t.Fatalf("read retention audit event: %v", err)
	}
	for _, want := range []string{"caslink_backup_2000-01-01.tar.gz", "reason=retention_policy", "remaining_count=0"} {
		if !strings.Contains(details, want) {
			t.Errorf("retention audit details %q missing %q", details, want)
		}
	}
	if action != "backup.retention_cleanup" {
		t.Errorf("retention audit action = %q", action)
	}
}
