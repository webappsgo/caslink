package logger

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAppendAuditMasksSensitiveValuesAndDerivesMetadata(t *testing.T) {
	dir := t.TempDir()
	appLogger, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer appLogger.Close()
	if _, err := appLogger.AppendAudit(AuditEvent{
		Event:   "admin.settings_changed",
		Actor:   AuditActor{Type: "admin", ID: "john@example.com"},
		Target:  &AuditTarget{Type: "api_token", ID: "adm_0123456789abcdefghij0123456789ab"},
		Details: map[string]any{"email": "john@example.com", "password": "plain-secret", "note": "contact jane@example.org; token=raw-token-value"},
		Result:  "failure",
	}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	encoded := string(data)
	for _, forbidden := range []string{"john@example.com", "jane@example.org", "plain-secret", "adm_0123456789abcdefghij0123456789ab", "raw-token-value"} {
		if strings.Contains(encoded, forbidden) {
			t.Errorf("audit log contains sensitive value %q: %s", forbidden, encoded)
		}
	}
	if !strings.Contains(encoded, "j***n@e***.com") || !strings.Contains(encoded, `"password":"xxxxx"`) || !strings.Contains(encoded, "token=xxxxx") {
		t.Errorf("audit details were not masked as expected: %s", encoded)
	}
	var event AuditEvent
	if err := json.Unmarshal(data[:len(data)-1], &event); err != nil {
		t.Fatalf("decode audit event: %v", err)
	}
	if event.Category != "configuration" || event.Severity != "error" || event.Result != "failure" {
		t.Errorf("derived audit metadata category/severity/result = %q/%q/%q", event.Category, event.Severity, event.Result)
	}
}

func TestAuditConfigurationFiltersEventsAndMasksFields(t *testing.T) {
	dir := t.TempDir()
	appLogger, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer appLogger.Close()
	appLogger.ConfigureAudit(AuditConfig{
		Enabled: true, Events: map[string]bool{"authentication": false, "configuration": true},
		MaskUsernames: true, IncludeUserAgent: false,
	})
	if id, err := appLogger.AppendAudit(AuditEvent{Event: "admin.login", Actor: AuditActor{Type: "admin", ID: "steward"}, Result: "success"}); err != nil || id != "" {
		t.Fatalf("filtered event = %q, %v; want no entry", id, err)
	}
	if _, err := appLogger.AppendAudit(AuditEvent{
		Event: "admin.settings_changed", Actor: AuditActor{Type: "admin", ID: "steward", UserAgent: "browser"},
		Details: map[string]any{"admin_username": "steward", "changed": "branding"}, Result: "success",
	}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "browser") || strings.Contains(string(data), "steward") || !strings.Contains(string(data), `"uid":"s***"`) || !strings.Contains(string(data), `"admin_username":"s***"`) {
		t.Errorf("audit field policy was not applied: %s", data)
	}
}

func TestAuditRedactionPreservesConfigurationKeyNames(t *testing.T) {
	dir := t.TempDir()
	appLogger, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer appLogger.Close()
	if _, err := appLogger.AppendAudit(AuditEvent{
		Event: "config.file_changed", Actor: AuditActor{Type: "system"},
		Details: map[string]any{
			"changed_keys":          []string{"server.port", "logging.level"},
			"rejected_keys":         []string{"server.admin_path"},
			"server.operator_token": "sensitive-token-value",
		},
		Source: "config_file", Result: "success",
	}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	encoded := string(data)
	for _, field := range []string{`"changed_keys":["server.port","logging.level"]`, `"rejected_keys":["server.admin_path"]`, `"server.operator_token":"xxxxx"`} {
		if !strings.Contains(encoded, field) {
			t.Errorf("audit log is missing safe key names or secret masking %s: %s", field, encoded)
		}
	}
	if strings.Contains(encoded, "sensitive-token-value") {
		t.Fatalf("audit log exposed a secret value: %s", encoded)
	}
}

func TestSanitizeAuditMasksShortEmailAndKeyFields(t *testing.T) {
	got := SanitizeAuditText("a@b.co api_key=raw-key encryption_key=secret-value")
	for _, forbidden := range []string{"a@b.co", "raw-key", "secret-value"} {
		if strings.Contains(got, forbidden) {
			t.Errorf("sanitized audit text retains %q: %s", forbidden, got)
		}
	}
	if !strings.Contains(got, "a***@b***.co") {
		t.Errorf("single-character email was not masked: %s", got)
	}
}

func TestAuditCategoryMapsTokenUsageAndAdminLifecycle(t *testing.T) {
	for event, want := range map[string]string{
		"api.token_used": "token_usage", "admin.created": "users", "admin.login_failed": "authentication",
	} {
		if got := auditCategory(event); got != want {
			t.Errorf("auditCategory(%q) = %q, want %q", event, got, want)
		}
	}
}
