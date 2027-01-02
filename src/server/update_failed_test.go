package server

import (
	"context"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/server/service"
)

func TestNotifyUpdateFailedRecordsOnlyPreReplacementFailure(t *testing.T) {
	st := newSchemaTestStore(t)
	srv := &Server{store: st, notificationService: service.NewNotificationService(st)}
	if err := srv.NotifyUpdateFailed(context.Background(), "v1.2.3", "checksum", "release checksum did not match"); err != nil {
		t.Fatalf("NotifyUpdateFailed() error = %v", err)
	}
	events, _, err := service.NewAuditService(st).ListEvents(context.Background(), 1, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Action != "update.failed" {
		t.Fatalf("update failure audit events = %+v, want one update.failed event", events)
	}
	for _, expected := range []string{`"version":"v1.2.3"`, `"failure_stage":"checksum"`} {
		if !strings.Contains(events[0].Details, expected) {
			t.Errorf("update.failed details %q do not contain %q", events[0].Details, expected)
		}
	}
	if strings.Contains(events[0].Details, "path") || strings.Contains(events[0].Details, "secret") {
		t.Fatalf("update.failed details expose a path or credential: %s", events[0].Details)
	}
}

func TestNotifyUpdateFailedRejectsUnsafeDetails(t *testing.T) {
	st := newSchemaTestStore(t)
	srv := &Server{store: st, notificationService: service.NewNotificationService(st)}
	for _, test := range []struct {
		version, stage, reason string
	}{
		{"../v1.2.3", "checksum", "bad digest"},
		{"v1.2.3", "checksum", "/private/install/path"},
		{"v1.2.3", "bad/stage", "bad digest"},
	} {
		if err := srv.NotifyUpdateFailed(context.Background(), test.version, test.stage, test.reason); err == nil {
			t.Errorf("NotifyUpdateFailed(%q, %q, %q) accepted unsafe details", test.version, test.stage, test.reason)
		}
	}
}
