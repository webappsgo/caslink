package service

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/webappsgo/caslink/src/config"
)

func TestAssessComplianceUsesEnabledServerInventoryAndExactScore(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Compliance.GDPR = true
	evidence := map[string]ComplianceEvidence{
		ComplianceControlID("gdpr", "Cookie consent"): {Status: "partial", Source: "server.privacy.consent", Class: "configuration gap", Remediation: "/server/administration/privacy"},
		ComplianceControlID("gdpr", "Data export"):    {Status: "pass", Source: "GET /users/data/export", Class: "route health", Remediation: "/users/data/export"},
	}
	assessment, err := AssessCompliance(*cfg, evidence)
	if err != nil {
		t.Fatalf("assess compliance: %v", err)
	}
	var gdpr ComplianceStandardAssessment
	for _, standard := range assessment.Results {
		if standard.Standard == "gdpr" {
			gdpr = standard
		}
	}
	if !gdpr.Enabled || gdpr.Score == nil || *gdpr.Score != 75 || gdpr.Pass != 1 || gdpr.Partial != 1 || gdpr.Fail != 0 {
		t.Fatalf("GDPR assessment = %#v, want score 75 from one pass and one partial", gdpr)
	}
	if len(gdpr.Findings) != 1 || gdpr.Findings[0].Severity != "medium" || gdpr.Findings[0].Evidence == "" || gdpr.Findings[0].Remediation == "" {
		t.Fatalf("GDPR findings = %#v", gdpr.Findings)
	}
	if assessment.Scores["ccpa"] != nil {
		t.Fatalf("disabled standard score = %v, want null", assessment.Scores["ccpa"])
	}
}

func TestComplianceReportPersistsImmutableReadySnapshot(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	cfg := config.DefaultConfig()
	cfg.Server.Compliance.GDPR = true
	svc := NewComplianceReportService(st)
	id, err := svc.Create(ctx, "gdpr", *cfg)
	if err != nil {
		t.Fatalf("create compliance report: %v", err)
	}
	report, err := svc.Get(ctx, id)
	if err != nil {
		t.Fatalf("read compliance report: %v", err)
	}
	if report.Status != "ready" || report.ID != id || !json.Valid(report.Snapshot) {
		t.Fatalf("report = %#v, snapshot valid = %t", report, json.Valid(report.Snapshot))
	}
	var snapshot ComplianceAssessment
	if err := json.Unmarshal(report.Snapshot, &snapshot); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if len(snapshot.Standards) != 1 || snapshot.Standards[0] != "gdpr" || snapshot.Scores["gdpr"] != nil {
		t.Fatalf("snapshot = %#v", snapshot)
	}
	if _, err := svc.Create(ctx, "unknown", *cfg); err == nil {
		t.Fatal("report for unknown standard succeeded")
	}
}
