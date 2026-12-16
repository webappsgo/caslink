package service

import (
	"encoding/base64"
	"strings"

	"github.com/webappsgo/caslink/src/config"
)

func ConfigComplianceEvidence(cfg config.ServerConfig) map[string]ComplianceEvidence {
	controls, err := complianceControls()
	if err != nil {
		return nil
	}
	evidence := make(map[string]ComplianceEvidence)
	key, keyErr := base64.StdEncoding.DecodeString(cfg.Server.Security.RuntimeEncryptionKey())
	encryptionReady := keyErr == nil && len(key) == 32
	for _, control := range controls {
		if control.Kind != "Server" {
			continue
		}
		id := ComplianceControlID(control.Standard, control.Requirement)
		requirement := strings.ToLower(strings.TrimSpace(control.Requirement))
		var check ComplianceEvidence
		switch requirement {
		case "cookie consent", "consent":
			ready := cfg.Server.Privacy.Consent.Message != "" && cfg.Server.Privacy.Consent.Buttons.Accept != "" && cfg.Server.Privacy.Consent.Buttons.Decline != ""
			check = configuredEvidence(ready, "server.privacy.consent", "/server/privacy")
		case "data export":
			check = configuredEvidence(cfg.Server.Privacy.Retention.ExportAvailable, "server.privacy.retention.export_available", "/server/administration/privacy")
		case "data deletion":
			check = configuredEvidence(cfg.Server.Privacy.Retention.DeletionAvailable, "server.privacy.retention.deletion_available", "/server/administration/privacy")
		case "privacy policy", "privacy notice", "openness", "notification":
			check = configuredEvidence(true, "GET /server/privacy", "/server/privacy")
		case "dpo contact", "dpo requirement":
			ready := cfg.Server.Contact.DPO.Email != "" || cfg.Server.Contact.General.Email != ""
			check = configuredEvidence(ready, "server.contact.dpo.email", "/server/dpo")
		case "phi encryption", "data encryption at rest", "encryption at rest":
			check = configuredEvidence(encryptionReady, "server.security.encryption_key", "/server/administration/security/encryption")
		case "data encryption in transit", "encryption in transit":
			check = configuredEvidence(cfg.Server.SSL.Enabled, "server.ssl.enabled", "/server/administration/ssl")
		case "password policy":
			policy := config.EffectivePasswordPolicy(cfg.Server.Security.Password, cfg.Server.Compliance)
			check = ComplianceEvidence{Status: "pass", Source: "server.security.password.min_length", Class: "policy", Remediation: "/server/administration/security/password"}
			if policy.MinLength < 12 {
				check.Status = "fail"
			}
		}
		if check.Status != "" {
			evidence[id] = check
		}
	}
	return evidence
}

func configuredEvidence(ready bool, source, remediation string) ComplianceEvidence {
	status := "pass"
	if !ready {
		status = "fail"
	}
	return ComplianceEvidence{Status: status, Source: source, Class: "configuration", Remediation: remediation}
}
