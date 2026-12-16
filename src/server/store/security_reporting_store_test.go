package store

import (
	"context"
	"testing"
	"time"
)

func TestCaptchaChallengesAreSingleUseAndExpire(t *testing.T) {
	store := newSchemaTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, time.March, 10, 12, 0, 0, 0, time.UTC)
	if err := store.InsertCaptchaChallenge("valid", "answer-hash", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if accepted, err := store.ConsumeCaptchaChallenge("valid", "wrong-hash", now); err != nil || accepted {
		t.Fatalf("wrong CAPTCHA answer = (%v, %v)", accepted, err)
	}
	if accepted, err := store.ConsumeCaptchaChallenge("valid", "answer-hash", now); err != nil || accepted {
		t.Fatalf("challenge with a failed attempt was not consumed: (%v, %v)", accepted, err)
	}
	if err := store.InsertCaptchaChallenge("single-use", "answer-hash", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if accepted, err := store.ConsumeCaptchaChallenge("single-use", "answer-hash", now); err != nil || !accepted {
		t.Fatalf("valid CAPTCHA answer = (%v, %v)", accepted, err)
	}
	if accepted, err := store.ConsumeCaptchaChallenge("single-use", "answer-hash", now); err != nil || accepted {
		t.Fatalf("CAPTCHA challenge was accepted more than once: (%v, %v)", accepted, err)
	}
	if err := store.InsertCaptchaChallenge("expired", "answer-hash", now); err != nil {
		t.Fatal(err)
	}
	if accepted, err := store.ConsumeCaptchaChallenge("expired", "answer-hash", now); err != nil || accepted {
		t.Fatalf("expired CAPTCHA answer = (%v, %v)", accepted, err)
	}
	if err := store.InsertCaptchaChallenge("cleanup", "answer-hash", now); err != nil {
		t.Fatal(err)
	}
	removed, err := store.CleanupCaptchaChallenges(ctx, now)
	if err != nil || removed != 1 {
		t.Fatalf("CleanupCaptchaChallenges() = (%d, %v), want (1, nil)", removed, err)
	}
}

func TestSecurityReportStatusTokenAndDisclosureCredit(t *testing.T) {
	store := newSchemaTestStore(t)
	report := SecurityReport{
		TrackingID: "sec_0123456789abcdef", IDWindow: 1, Severity: "high", Component: "web",
		Status: "triaged", BodyEncrypted: "encrypted-body", BodyAlgorithm: "aes-256-gcm",
		ContactEncrypted: "encrypted-contact", CreditPreference: "no", TokenHash: "status-token-hash",
	}
	if err := store.InsertSecurityReport(report); err != nil {
		t.Fatal(err)
	}
	if result, accepted, err := store.ConsumeSecurityReportToken(report.TrackingID, "wrong-hash", "2026-03-10"); err != nil || accepted || result != (SecurityReportStatus{}) {
		t.Fatalf("wrong report status token = (%+v, %v, %v)", result, accepted, err)
	}
	if result, accepted, err := store.ConsumeSecurityReportToken(report.TrackingID, report.TokenHash, "2026-03-10"); err != nil || !accepted || result.Status != "triaged" {
		t.Fatalf("valid report status token = (%+v, %v, %v)", result, accepted, err)
	}
	if _, accepted, err := store.ConsumeSecurityReportToken(report.TrackingID, report.TokenHash, "2026-03-10"); err != nil || accepted {
		t.Fatalf("report status token was reused on the same UTC day: accepted=%v err=%v", accepted, err)
	}
	if _, accepted, err := store.ConsumeSecurityReportToken(report.TrackingID, report.TokenHash, "2026-03-11"); err != nil || !accepted {
		t.Fatalf("report status token did not renew on the next UTC day: accepted=%v err=%v", accepted, err)
	}

	if err := store.UpdateSecurityReport(report.TrackingID, "triaged", "disclosed", "critical", "Patch released", "2026-03-11", "CVE-2026-N1234", "anon", "", "2026-03-11"); err != nil {
		t.Fatal(err)
	}
	updated, err := store.GetSecurityReport(report.TrackingID)
	if err != nil || updated.Status != "disclosed" || updated.Severity != "critical" || updated.Comment != "Patch released" || updated.DisclosureDate != "2026-03-11" || updated.CVEID != "CVE-2026-N1234" || updated.ClosedAt == "" {
		t.Fatalf("updated security report = (%+v, %v)", updated, err)
	}
	closedAt := updated.ClosedAt
	if err := store.UpdateSecurityReport(report.TrackingID, "disclosed", "disclosed", "critical", "Patch released", "2026-03-11", "CVE-2026-N12345", "anon", "", "2026-03-12"); err != nil {
		t.Fatal(err)
	}
	updated, err = store.GetSecurityReport(report.TrackingID)
	if err != nil || updated.ClosedAt != closedAt || updated.CVEID != "CVE-2026-N12345" {
		t.Fatalf("CVE update changed closed timestamp: (%+v, %v)", updated, err)
	}
	thanks, err := store.ListSecurityThanks()
	if err != nil || len(thanks) != 1 || thanks[0]["credit"] != "Anonymous Researcher #1" || thanks[0]["severity"] != "critical" || thanks[0]["date"] != "2026-03-11" {
		t.Fatalf("disclosed researcher credit = (%v, %v)", thanks, err)
	}
	adminThanks, err := store.ListAdminSecurityThanks("disclosed_on")
	if err != nil || len(adminThanks) != 1 || !adminThanks[0].Visible || adminThanks[0].TrackingID != report.TrackingID {
		t.Fatalf("admin researcher acknowledgments = (%+v, %v)", adminThanks, err)
	}
	if err := store.UpdateSecurityThanks(context.Background(), report.TrackingID, "Anonymous Researcher #1", "", false); err != nil {
		t.Fatal(err)
	}
	thanks, err = store.ListSecurityThanks()
	if err != nil || len(thanks) != 0 {
		t.Fatalf("hidden researcher acknowledgment remained public = (%v, %v)", thanks, err)
	}
	adminThanks, err = store.ListAdminSecurityThanks("severity")
	if err != nil || len(adminThanks) != 1 || adminThanks[0].Visible || adminThanks[0].Credit != "Anonymous Researcher #1" || adminThanks[0].Handle != "" || adminThanks[0].CreditPref != "anon" {
		t.Fatalf("edited admin researcher acknowledgment = (%+v, %v)", adminThanks, err)
	}
	if err := store.UpdateSecurityThanks(context.Background(), "missing", "Credit", "", true); err == nil {
		t.Fatal("updating a missing researcher acknowledgment succeeded")
	}
	all, err := store.ListSecurityReports("")
	if err != nil || len(all) != 1 || all[0].TrackingID != report.TrackingID {
		t.Fatalf("all security reports = (%v, %v)", all, err)
	}
	disclosed, err := store.ListSecurityReports("disclosed")
	if err != nil || len(disclosed) != 1 {
		t.Fatalf("disclosed security reports = (%v, %v)", disclosed, err)
	}
	if _, err := store.GetSecurityReport("missing"); err == nil {
		t.Fatal("missing security report did not return an error")
	}
}
