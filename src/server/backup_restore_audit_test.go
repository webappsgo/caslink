package server

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/logger"
)

func TestApplyPendingBackupRestoreAuditsOutcome(t *testing.T) {
	for _, test := range []struct {
		name       string
		restoreErr error
		action     string
		result     string
	}{
		{name: "success", action: "backup.restored", result: "success"},
		{name: "failure", restoreErr: errors.New("restore operation failed"), action: "backup.failed", result: "failure"},
	} {
		t.Run(test.name, func(t *testing.T) {
			logDir := t.TempDir()
			appLogger, err := logger.New(logDir, false)
			if err != nil {
				t.Fatal(err)
			}
			defer appLogger.Close()

			server := &Server{
				log:                appLogger,
				pendingRestoreName: "caslink_backup_2000-01-01.tar.gz",
				pendingRestore: func() error {
					return test.restoreErr
				},
			}
			err = server.applyPendingBackupRestore()
			if test.restoreErr == nil && err != nil {
				t.Fatalf("restore returned unexpected error: %v", err)
			}
			if test.restoreErr != nil && (err == nil || !strings.Contains(err.Error(), test.restoreErr.Error())) {
				t.Fatalf("restore error = %v, want wrapped %q", err, test.restoreErr)
			}

			auditLog, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
			if err != nil {
				t.Fatal(err)
			}
			var event logger.AuditEvent
			if err := json.Unmarshal([]byte(strings.TrimSpace(string(auditLog))), &event); err != nil {
				t.Fatalf("decode audit event %q: %v", auditLog, err)
			}
			if event.Event != test.action || event.Result != test.result {
				t.Errorf("audit event/result = %q/%q, want %q/%q", event.Event, event.Result, test.action, test.result)
			}
			details, err := json.Marshal(event.Details)
			if err != nil {
				t.Fatal(err)
			}
			if test.restoreErr == nil && (!strings.Contains(string(details), "caslink_backup_2000-01-01.tar.gz") || event.Target == nil || event.Target.Type != "backup" || event.Target.ID != "caslink_backup_2000-01-01.tar.gz") {
				t.Errorf("restore success audit event has incomplete backup details: %+v", event)
			}
		})
	}
}
