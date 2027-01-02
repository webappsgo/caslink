package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/logger"
	"github.com/webappsgo/caslink/src/server/store"
)

// TestRecordEventAndListEvents covers the happy path: recording several
// events (with and without a user ID) and reading them back most-recent
// first, along with the correct total count.
func TestRecordEventAndListEvents(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuditService(st)
	ctx := context.Background()

	uid := int64(42)
	events := []struct {
		userID   *int64
		userType string
		action   string
	}{
		{nil, "system", "startup"},
		{&uid, "admin", "login"},
		{&uid, "admin", "logout"},
	}

	for _, e := range events {
		if err := svc.RecordEvent(ctx, e.userID, e.userType, e.action, "resource", "details", "127.0.0.1", "test-agent"); err != nil {
			t.Fatalf("RecordEvent(%q) failed: %v", e.action, err)
		}
		// Ensure created_at ordering is distinguishable across inserts.
		time.Sleep(time.Millisecond)
	}

	entries, total, err := svc.ListEvents(ctx, 1, 50)
	if err != nil {
		t.Fatalf("ListEvents failed: %v", err)
	}
	if total != len(events) {
		t.Fatalf("total = %d, want %d", total, len(events))
	}
	if len(entries) != len(events) {
		t.Fatalf("len(entries) = %d, want %d", len(entries), len(events))
	}

	// Most-recent-first: last recorded event ("logout") must come first.
	if entries[0].Action != "logout" {
		t.Errorf("entries[0].Action = %q, want %q", entries[0].Action, "logout")
	}
	if entries[len(entries)-1].Action != "startup" {
		t.Errorf("entries[last].Action = %q, want %q", entries[len(entries)-1].Action, "startup")
	}

	// Nil vs non-nil UserID must round-trip correctly.
	if entries[len(entries)-1].UserID != nil {
		t.Errorf("expected nil UserID for system event, got %v", *entries[len(entries)-1].UserID)
	}
	if entries[0].UserID == nil || *entries[0].UserID != uid {
		t.Errorf("expected UserID %d for admin event, got %v", uid, entries[0].UserID)
	}
}

func TestRecordEventAppendsAuthoritativeAuditBeforeDatabaseMirror(t *testing.T) {
	st := newFullSchemaStore(t)
	logDir := t.TempDir()
	appLogger, err := logger.New(logDir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer appLogger.Close()
	st.SetAuditLogger(appLogger)
	svc := NewAuditService(st)
	userID := int64(12)
	ctx := WithAuditSource(context.Background(), "web")
	if err := svc.RecordEvent(ctx, &userID, "admin", "admin.settings_changed", "contact:john@example.com", "email=jane@example.org;password=secret-value", "203.0.113.8", "test-agent"); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var event logger.AuditEvent
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(data))), &event); err != nil {
		t.Fatalf("decode authoritative event: %v", err)
	}
	if event.Event != "admin.settings_changed" || event.Actor.Type != "admin" || event.Actor.ID != "12" || event.Actor.IP != "" || event.Source != "web" {
		t.Errorf("authoritative audit event fields: event=%q actor_type=%q actor_id=%q actor_ip=%q source=%q", event.Event, event.Actor.Type, event.Actor.ID, event.Actor.IP, event.Source)
	}
	var mirroredDetails, mirroredResource, category, level, actorType, actorID, actorIP, targetType, targetID string
	var timestamp int64
	var success int
	if err := st.ServerDB.QueryRow(`SELECT details, target_type || ':' || target_id, timestamp, level, category, actor_type, actor_id, actor_ip, target_type, target_id, success FROM audit_log WHERE action=?`, event.Event).Scan(&mirroredDetails, &mirroredResource, &timestamp, &level, &category, &actorType, &actorID, &actorIP, &targetType, &targetID, &success); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mirroredDetails, "test-agent") {
		t.Errorf("mirror details omitted configured user agent: %q", mirroredDetails)
	}
	var mirrorPayload map[string]any
	if err := json.Unmarshal([]byte(mirroredDetails), &mirrorPayload); err != nil {
		t.Fatalf("decode queryable audit mirror details: %v", err)
	}
	if mirrorPayload["audit_id"] != event.ID {
		t.Errorf("database mirror details %q do not contain authoritative ULID %q", mirroredDetails, event.ID)
	}
	if timestamp == 0 || level != "info" || category != "configuration" || actorType != "admin" || actorID != "12" || actorIP != "" || targetType != "contact" || targetID != "j***n@e***.com" || success != 1 {
		t.Errorf("queryable audit schema fields = %d/%q/%q/%q/%q/%q/%q/%q/%d", timestamp, level, category, actorType, actorID, actorIP, targetType, targetID, success)
	}
	for _, forbidden := range []string{"john@example.com", "jane@example.org", "secret-value"} {
		if strings.Contains(mirroredDetails+mirroredResource+string(data), forbidden) {
			t.Errorf("audit output exposes sensitive value %q", forbidden)
		}
	}
}

func TestRecordEventCategoryOptOutSkipsFileAndDatabase(t *testing.T) {
	st := newFullSchemaStore(t)
	logDir := t.TempDir()
	appLogger, err := logger.New(logDir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer appLogger.Close()
	appLogger.ConfigureAudit(logger.AuditConfig{Enabled: true, Events: map[string]bool{"authentication": false}})
	st.SetAuditLogger(appLogger)
	if err := NewAuditService(st).RecordEvent(context.Background(), nil, "anonymous", "admin.login", "", "", "", ""); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := st.ServerDB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='admin.login'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("disabled category created %d database mirror rows", count)
	}
	data, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if len(strings.TrimSpace(string(data))) != 0 {
		t.Fatalf("disabled category created an audit file event: %s", data)
	}
}

func TestRecordEventKeepsAuthoritativeEntryWhenMirrorFails(t *testing.T) {
	st := newFullSchemaStore(t)
	logDir := t.TempDir()
	appLogger, err := logger.New(logDir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer appLogger.Close()
	st.SetAuditLogger(appLogger)
	if _, err := st.ServerDB.Exec(`DROP TABLE audit_log`); err != nil {
		t.Fatal(err)
	}
	if err := NewAuditService(st).RecordEvent(context.Background(), nil, "system", "server.started", "server", "", "", ""); err != nil {
		t.Fatalf("best-effort mirror failure blocked the event: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("audit log contains %d entries, want original event and mirror failure: %s", len(lines), data)
	}
	var failed logger.AuditEvent
	if err := json.Unmarshal([]byte(lines[1]), &failed); err != nil {
		t.Fatal(err)
	}
	if failed.Event != "audit.mirror_failed" || failed.Result != "failure" {
		t.Errorf("mirror failure event = %+v", failed)
	}
}

func TestUserDataRequestAuditMirrorFailureDoesNotRollbackAcrossDatabaseRoles(t *testing.T) {
	st := newSplitSchemaStore(t)
	logDir := t.TempDir()
	appLogger, err := logger.New(logDir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer appLogger.Close()
	st.SetAuditLogger(appLogger)
	if _, err := st.ServerDB.Exec(`DROP TABLE audit_log`); err != nil {
		t.Fatal(err)
	}
	audit := NewAuditService(st)
	data := NewUserDataService(st)
	data.SetAuditService(audit)
	request, reused, err := data.CreateRequest(context.Background(), 83, "export")
	if err != nil || reused {
		t.Fatalf("CreateRequest = %+v, reused %t, err %v", request, reused, err)
	}
	owned, err := data.GetRequest(context.Background(), 83, request.ID)
	if err != nil || owned.Status != "queued" {
		t.Fatalf("request after server mirror failure = %+v, err %v", owned, err)
	}
	entries, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(entries)), "\n")
	if len(lines) != 2 {
		t.Fatalf("authoritative log has %d entries, want request and mirror-failure events: %s", len(lines), entries)
	}
	var requestEvent, failureEvent logger.AuditEvent
	if err := json.Unmarshal([]byte(lines[0]), &requestEvent); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &failureEvent); err != nil {
		t.Fatal(err)
	}
	if requestEvent.Event != "compliance.data_export_requested" || failureEvent.Event != "audit.mirror_failed" {
		t.Fatalf("authoritative events = %q, %q", requestEvent.Event, failureEvent.Event)
	}
}

func TestRecordEventTxLeavesAuthoritativeEntryWhenTransactionRollsBack(t *testing.T) {
	st := newFullSchemaStore(t)
	logDir := t.TempDir()
	appLogger, err := logger.New(logDir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer appLogger.Close()
	st.SetAuditLogger(appLogger)
	svc := NewAuditService(st)
	rollback := errors.New("force transaction rollback")
	err = st.Write(context.Background(), store.UsersRole, func(tx *sql.Tx) error {
		if err := svc.RecordEventTx(context.Background(), tx, nil, "system", "server.started", "server", "", "", ""); err != nil {
			return err
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatalf("transaction error = %v, want forced rollback", err)
	}
	var mirrored int
	if err := st.ServerDB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='server.started'`).Scan(&mirrored); err != nil {
		t.Fatal(err)
	}
	if mirrored != 0 {
		t.Fatalf("rolled-back mirror contains %d event rows, want 0", mirrored)
	}
	data, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var event logger.AuditEvent
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(data))), &event); err != nil {
		t.Fatalf("decode authoritative event after rollback: %v", err)
	}
	if event.Event != "server.started" {
		t.Errorf("authoritative event after rollback = %q", event.Event)
	}
}

// TestListEventsEmpty covers the zero-state: no rows recorded yet.
func TestListEventsEmpty(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuditService(st)
	ctx := context.Background()

	entries, total, err := svc.ListEvents(ctx, 1, 50)
	if err != nil {
		t.Fatalf("ListEvents failed: %v", err)
	}
	if total != 0 {
		t.Errorf("total = %d, want 0", total)
	}
	if len(entries) != 0 {
		t.Errorf("len(entries) = %d, want 0", len(entries))
	}
}

func TestListComplianceEventsFiltersAndPaginates(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuditService(st)
	ctx := context.Background()

	for _, action := range []string{"login", "compliance.standard_enabled", "compliance.consent_updated", "admin.settings_changed"} {
		if err := svc.RecordEvent(ctx, nil, "system", action, "resource", "details", "127.0.0.1", "test-agent"); err != nil {
			t.Fatalf("RecordEvent(%q): %v", action, err)
		}
	}

	entries, total, err := svc.ListComplianceEvents(ctx, 1, 1)
	if err != nil {
		t.Fatalf("ListComplianceEvents: %v", err)
	}
	if total != 2 || len(entries) != 1 {
		t.Fatalf("page returned %d entries and total %d, want 1 and 2", len(entries), total)
	}
	if entries[0].Action != "compliance.consent_updated" {
		t.Fatalf("first compliance event = %q, want newest compliance event", entries[0].Action)
	}
	entries, _, err = svc.ListComplianceEvents(ctx, 2, 1)
	if err != nil {
		t.Fatalf("ListComplianceEvents page 2: %v", err)
	}
	if len(entries) != 1 || entries[0].Action != "compliance.standard_enabled" {
		t.Fatalf("second compliance page = %#v", entries)
	}
}

func TestListComplianceEventsCursorFiltersAndPaginates(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuditService(st)
	ctx := context.Background()
	for _, action := range []string{"compliance.first", "compliance.second", "security.login_failed"} {
		if err := svc.RecordEvent(ctx, nil, "system", action, "resource", "submitted-name@example.test", "192.0.2.9", "audit-test-agent"); err != nil {
			t.Fatalf("RecordEvent(%q): %v", action, err)
		}
	}
	for action, timestamp := range map[string]int64{"compliance.first": 100, "compliance.second": 200, "security.login_failed": 300} {
		if _, err := st.ServerDB.ExecContext(ctx, `UPDATE audit_log SET timestamp=? WHERE action=?`, timestamp, action); err != nil {
			t.Fatalf("set timestamp for %s: %v", action, err)
		}
	}
	from, to := time.Unix(100, 0).UTC(), time.Unix(200, 0).UTC()
	filter := ComplianceAuditFilter{Limit: 1, From: &from, To: &to}
	first, err := svc.ListComplianceEventsCursor(ctx, filter)
	if err != nil {
		t.Fatalf("ListComplianceEventsCursor first page: %v", err)
	}
	if len(first.Entries) != 1 || first.Entries[0].Action != "compliance.second" || !first.HasMore || first.NextCursor == "" {
		t.Fatalf("first compliance page = %#v", first)
	}
	if first.Entries[0].IPAddress != "" || first.Entries[0].UserAgent != "audit-test-agent" {
		t.Fatalf("compliance event request metadata = (%q, %q)", first.Entries[0].IPAddress, first.Entries[0].UserAgent)
	}
	filter.Cursor = first.NextCursor
	second, err := svc.ListComplianceEventsCursor(ctx, filter)
	if err != nil {
		t.Fatalf("ListComplianceEventsCursor second page: %v", err)
	}
	if len(second.Entries) != 1 || second.Entries[0].Action != "compliance.first" || second.HasMore || second.NextCursor != "" {
		t.Fatalf("second compliance page = %#v", second)
	}
	filter.Cursor = "invalid"
	if _, err := svc.ListComplianceEventsCursor(ctx, filter); !errors.Is(err, ErrInvalidComplianceAuditFilter) {
		t.Fatalf("invalid cursor error = %v, want ErrInvalidComplianceAuditFilter", err)
	}
	filter = ComplianceAuditFilter{Limit: 10, EventType: "compliance.second"}
	filtered, err := svc.ListComplianceEventsCursor(ctx, filter)
	if err != nil || len(filtered.Entries) != 1 || filtered.Entries[0].Action != "compliance.second" {
		t.Fatalf("event type filter = %#v, err=%v", filtered, err)
	}
}

// TestListEventsPaginationBoundaries covers page<=0, limit<=0, and
// limit>250 normalization, plus actual pagination across pages.
func TestListEventsPaginationBoundaries(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuditService(st)
	ctx := context.Background()

	// Record 3 events, using the action field to track insertion order.
	for i := 0; i < 3; i++ {
		if err := svc.RecordEvent(ctx, nil, "system", "event", "resource", "details", "127.0.0.1", "test-agent"); err != nil {
			t.Fatalf("RecordEvent failed: %v", err)
		}
		time.Sleep(time.Millisecond)
	}

	cases := []struct {
		name  string
		page  int
		limit int
	}{
		{"zero page", 0, 50},
		{"negative page", -1, 50},
		{"zero limit", 1, 0},
		{"negative limit", 1, -5},
		{"limit over max", 1, 251},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entries, total, err := svc.ListEvents(ctx, tc.page, tc.limit)
			if err != nil {
				t.Fatalf("ListEvents(%d, %d) failed: %v", tc.page, tc.limit, err)
			}
			if total != 3 {
				t.Errorf("total = %d, want 3", total)
			}
			// All boundary cases normalize to a limit that comfortably
			// covers the 3 inserted rows.
			if len(entries) != 3 {
				t.Errorf("len(entries) = %d, want 3", len(entries))
			}
		})
	}

	// Real pagination: limit 1 must split the 3 rows across 3 pages, in
	// most-recent-first order, with no overlap.
	var seen []int64
	for page := 1; page <= 3; page++ {
		entries, total, err := svc.ListEvents(ctx, page, 1)
		if err != nil {
			t.Fatalf("ListEvents(page=%d, limit=1) failed: %v", page, err)
		}
		if total != 3 {
			t.Errorf("total = %d, want 3", total)
		}
		if len(entries) != 1 {
			t.Fatalf("page %d: len(entries) = %d, want 1", page, len(entries))
		}
		seen = append(seen, entries[0].ID)
	}
	if seen[0] == seen[1] || seen[1] == seen[2] || seen[0] == seen[2] {
		t.Errorf("expected 3 distinct IDs across pages, got %v", seen)
	}
	// Page 1 (most recent) must have the highest ID; page 3 the lowest.
	if seen[0] <= seen[1] || seen[1] <= seen[2] {
		t.Errorf("expected descending IDs across pages, got %v", seen)
	}

	// Page far beyond available data returns an empty slice, not an error.
	entries, total, err := svc.ListEvents(ctx, 100, 50)
	if err != nil {
		t.Fatalf("ListEvents(page=100) failed: %v", err)
	}
	if total != 3 {
		t.Errorf("total = %d, want 3", total)
	}
	if len(entries) != 0 {
		t.Errorf("len(entries) = %d, want 0 for out-of-range page", len(entries))
	}
}

// TestRecordEventOptionalFields verifies empty optional values remain empty
// after structured details are decoded from the query mirror.
func TestRecordEventOptionalFields(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuditService(st)
	ctx := context.Background()

	if err := svc.RecordEvent(ctx, nil, "", "action-only", "", "", "", ""); err != nil {
		t.Fatalf("RecordEvent with empty optional fields failed: %v", err)
	}

	entries, _, err := svc.ListEvents(ctx, 1, 50)
	if err != nil {
		t.Fatalf("ListEvents failed: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("len(entries) = %d, want 1", len(entries))
	}
	e := entries[0]
	if e.Action != "action-only" {
		t.Errorf("Action = %q, want %q", e.Action, "action-only")
	}
	if e.UserID != nil {
		t.Errorf("expected nil UserID, got %v", *e.UserID)
	}
	if e.UserType != "anonymous" || e.Source != "api" || e.Resource != "" || e.Details != "" || e.IPAddress != "" || e.UserAgent != "" {
		t.Errorf("expected normalized anonymous actor and API source with empty optional values, got %+v", e)
	}
}

func TestRecordEventPreservesAuditSource(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuditService(st)
	ctx := WithAuditSource(context.Background(), "mcp")
	if err := svc.RecordEvent(ctx, nil, "system", "mcp.tool_called", "tool:get_urls", "", "127.0.0.1", "mcp-client"); err != nil {
		t.Fatalf("RecordEvent failed: %v", err)
	}
	entries, _, err := svc.ListEvents(context.Background(), 1, 10)
	if err != nil {
		t.Fatalf("ListEvents failed: %v", err)
	}
	if len(entries) != 1 || entries[0].Source != "mcp" {
		t.Fatalf("audit source = %#v, want mcp", entries)
	}
}
