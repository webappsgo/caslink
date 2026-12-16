package service

import (
	"testing"

	"github.com/webappsgo/caslink/src/config"
)

func TestConfigComplianceEvidenceReflectsPrivacyRequestAvailability(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Privacy.Retention.ExportAvailable = false
	cfg.Server.Privacy.Retention.DeletionAvailable = true
	evidence := ConfigComplianceEvidence(*cfg)
	if got := evidence[ComplianceControlID("gdpr", "Data export")].Status; got != "fail" {
		t.Fatalf("data export status = %q, want fail", got)
	}
	if got := evidence[ComplianceControlID("gdpr", "Data deletion")].Status; got != "pass" {
		t.Fatalf("data deletion status = %q, want pass", got)
	}
}
