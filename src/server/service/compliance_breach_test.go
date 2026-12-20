package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/config"
)

func ptrInt64(value int64) *int64 { return &value }

func TestBreachLifecyclePersistsAuditTimelineAndRejectsBackwardStatus(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	svc := NewBreachService(st, NewAuditService(st))
	now := time.Now().UTC().Truncate(time.Second)
	breach, err := svc.Create(ctx, BreachCreate{
		Severity: "medium", Type: "data exposure", Summary: "Exposure review",
		Description: "Internal investigation record", OccurredAt: now.Add(-time.Hour),
		DiscoveredAt: now, DetectedBy: "12", DetectionMethod: "manual",
		AffectedData: []string{"email"}, AffectedCount: 3,
		Compliance: config.ComplianceConfig{GDPR: true, HIPAA: true},
	}, ptrInt64(12), "12", "192.0.2.1", "test")
	if err != nil {
		t.Fatalf("create breach: %v", err)
	}
	if len(breach.ID) < 32 || breach.Status != BreachDetected {
		t.Fatalf("created breach = %#v", breach)
	}
	tooLongContainment := strings.Repeat("x", 4001)
	if _, err := svc.Update(ctx, breach.ID, nil, &tooLongContainment, nil, nil, ptrInt64(12), "12", "192.0.2.1", "test"); !errors.Is(err, ErrBreachInvalid) {
		t.Fatalf("containment note over 4000 characters error = %v, want ErrBreachInvalid", err)
	}
	if breach.NotifyDeadline.Sub(now) != 72*time.Hour || len(breach.Compliance) != 2 {
		t.Fatalf("breach deadline/compliance snapshot = %v %v", breach.NotifyDeadline, breach.Compliance)
	}
	loaded, err := svc.Get(ctx, breach.ID)
	if err != nil || !loaded.NotifyDeadline.Equal(breach.NotifyDeadline) || len(loaded.Compliance) != 2 {
		t.Fatalf("loaded breach deadline/compliance = %#v, %v", loaded, err)
	}
	status := BreachInvestigating
	rootCause, remediation := "Weak token validation", "Rotate affected credentials"
	updated, err := svc.Update(ctx, breach.ID, &status, nil, &rootCause, &remediation, ptrInt64(12), "12", "192.0.2.1", "test")
	if err != nil {
		t.Fatalf("advance breach: %v", err)
	}
	if updated.Status != BreachInvestigating || updated.RootCause != rootCause || updated.Remediation != remediation || len(updated.Timeline) != 3 {
		t.Fatalf("updated breach = %#v", updated)
	}
	backward := BreachDetected
	if _, err := svc.Update(ctx, breach.ID, &backward, nil, nil, nil, ptrInt64(12), "12", "192.0.2.1", "test"); !errors.Is(err, ErrBreachTransition) {
		t.Fatalf("backward transition error = %v, want ErrBreachTransition", err)
	}
	count, categories, counts, err := svc.Affected(ctx, breach.ID)
	if err != nil {
		t.Fatalf("aggregate affected summary: %v", err)
	}
	if count != 3 || len(categories) != 1 || categories[0] != "email" || counts != (BreachNotificationCounts{}) {
		t.Fatalf("affected summary = %d %v %#v", count, categories, counts)
	}
}

func TestBreachNotificationWindowUsesStrictestDeadline(t *testing.T) {
	for _, tc := range []struct {
		severity string
		policy   config.ComplianceConfig
		want     time.Duration
	}{
		{"critical", config.ComplianceConfig{HIPAA: true}, 0},
		{"high", config.ComplianceConfig{GDPR: true}, 24 * time.Hour},
		{"low", config.ComplianceConfig{GDPR: true, HIPAA: true}, 72 * time.Hour},
		{"low", config.ComplianceConfig{PDPA: true, HIPAA: true}, 72 * time.Hour},
		{"low", config.ComplianceConfig{HIPAA: true}, 7 * 24 * time.Hour},
	} {
		if got := breachNotificationWindow(tc.severity, tc.policy); got != tc.want {
			t.Errorf("breachNotificationWindow(%q, %#v) = %v, want %v", tc.severity, tc.policy, got, tc.want)
		}
	}
}

func TestBreachCreateRejectsInvalidInputs(t *testing.T) {
	input := BreachCreate{Severity: "urgent", Type: "exposure", Summary: "x", Description: "y", OccurredAt: time.Now(), DiscoveredAt: time.Now(), DetectionMethod: "manual", AffectedData: []string{"email"}}
	if validBreachCreate(input) {
		t.Fatal("invalid severity accepted")
	}
	input.Severity = "high"
	input.AffectedCount = -1
	if validBreachCreate(input) {
		t.Fatal("negative affected count accepted")
	}
}

func TestBreachNotificationsSnapshotAndFailedDeliveryCounts(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO users (username,email,password_hash,email_verified,use_account_email) VALUES (?,?,?,?,?)`,
		"notice-user", "notice@example.com", "unused", true, true); err != nil {
		t.Fatalf("insert notification recipient: %v", err)
	}
	svc := NewBreachService(st, nil)
	now := time.Now().UTC()
	breach, err := svc.Create(ctx, BreachCreate{Severity: "high", Type: "data exposure", Summary: "Notice test", Description: "Test incident",
		OccurredAt: now.Add(-time.Hour), DiscoveredAt: now, DetectionMethod: "manual", AffectedData: []string{"email"}}, nil, "system", "", "")
	if err != nil {
		t.Fatalf("create breach: %v", err)
	}
	if added, err := svc.QueueRecipients(ctx, breach.ID); err != nil || added != 1 {
		t.Fatalf("queue recipients = %d, %v; want 1, nil", added, err)
	}
	if added, err := svc.QueueRecipients(ctx, breach.ID); err != nil || added != 0 {
		t.Fatalf("repeat queue = %d, %v; want 0, nil", added, err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE users SET email='', email_verified=0 WHERE username=?`, "notice-user"); err != nil {
		t.Fatalf("remove deliverable address: %v", err)
	}
	sent := false
	counts, err := svc.ProcessQueuedNotifications(ctx, breach.ID, func(string, string, Breach) error {
		sent = true
		return nil
	})
	if err != nil {
		t.Fatalf("process notifications: %v", err)
	}
	if sent || counts != (BreachNotificationCounts{Failed: 1}) {
		t.Fatalf("delivery state = %#v, sender called=%t; want one failure without send", counts, sent)
	}
}
