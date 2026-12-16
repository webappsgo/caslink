package handler

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/config"
)

func TestAPIComplianceStandardsListsEveryStandard(t *testing.T) {
	h := &AdminHandler{cfg: &config.ServerConfig{}}
	w := httptest.NewRecorder()
	h.APIComplianceStandards(w, httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/compliance/standards", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
	}
	for _, standard := range complianceStandards {
		if !strings.Contains(w.Body.String(), `"standard": "`+standard.name+`"`) {
			t.Errorf("response is missing standard %q: %s", standard.name, w.Body.String())
		}
	}
}

func TestAPIComplianceAuditReturnsOnlyComplianceEvents(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	for _, action := range []string{"compliance.standard_enabled", "security.login_failed", "compliance.report_generated"} {
		if err := h.auditService.RecordEvent(t.Context(), nil, "system", action, "resource", "details", "192.0.2.1", "test-agent"); err != nil {
			t.Fatalf("record %s: %v", action, err)
		}
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/compliance/audit?limit=1", nil)
	response := httptest.NewRecorder()
	h.APIComplianceAudit(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	if !strings.Contains(body, `"has_more": true`) || !strings.Contains(body, `"event": "compliance.report_generated"`) {
		t.Fatalf("compliance audit response lacks newest event or cursor pagination: %s", body)
	}
	if !strings.Contains(body, `"source_ip": "192.0.2.1"`) || !strings.Contains(body, `"user_agent": "test-agent"`) {
		t.Fatalf("response omitted required request metadata: %s", body)
	}
	if strings.Contains(body, "security.login_failed") || strings.Contains(body, `"details"`) || strings.Contains(body, `"resource"`) {
		t.Fatalf("response exposed non-compliance events or submitted event details: %s", body)
	}
	cursor := ""
	for _, marker := range []string{`"cursor": "`} {
		index := strings.Index(body, marker)
		if index >= 0 {
			start := index + len(marker)
			end := strings.IndexByte(body[start:], '"')
			if end >= 0 {
				cursor = body[start : start+end]
			}
		}
	}
	if cursor == "" {
		t.Fatalf("next cursor missing: %s", body)
	}
	filtered := httptest.NewRecorder()
	h.APIComplianceAudit(filtered, httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/compliance/audit?event_type=compliance.standard_enabled&limit=5", nil))
	if filtered.Code != http.StatusOK || !strings.Contains(filtered.Body.String(), `"event": "compliance.standard_enabled"`) || strings.Contains(filtered.Body.String(), `"event": "compliance.report_generated"`) {
		t.Fatalf("event type filter response = %d %s", filtered.Code, filtered.Body.String())
	}
	invalid := httptest.NewRecorder()
	h.APIComplianceAudit(invalid, httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/compliance/audit?limit=101", nil))
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid limit status = %d, want 400", invalid.Code)
	}
}

func TestAPIComplianceStandardsPersistsAndUpdatesOneSetting(t *testing.T) {
	configDir := t.TempDir()
	h := &AdminHandler{cfg: &config.ServerConfig{}, configDir: configDir}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/compliance/standards", strings.NewReader(`{"standard":"gdpr","enabled":true}`))
	request.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.APIComplianceStandards(w, request)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
	}
	if !h.cfg.Server.Compliance.GDPR {
		t.Fatal("in-memory GDPR state was not updated")
	}
	data, err := os.ReadFile(configDir + "/server.yml")
	if err != nil {
		t.Fatalf("read persisted compliance settings: %v", err)
	}
	if !strings.Contains(string(data), "gdpr: true") {
		t.Fatalf("persisted config does not enable GDPR: %s", data)
	}
	if h.cfg.Server.Compliance.CCPA {
		t.Fatal("updating GDPR unexpectedly changed CCPA")
	}
}

func TestAPIComplianceStandardsRejectsInvalidRequests(t *testing.T) {
	for _, body := range []string{
		`{}`,
		`{"standard":"unknown","enabled":true}`,
		`{"standard":"gdpr","enabled":"yes"}`,
		`{"standard":"gdpr","enabled":true,"extra":false}`,
		`{"standard":"gdpr","enabled":true} {}`,
	} {
		h := &AdminHandler{cfg: &config.ServerConfig{}, configDir: t.TempDir()}
		request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/compliance/standards", strings.NewReader(body))
		w := httptest.NewRecorder()
		h.APIComplianceStandards(w, request)
		if w.Code != http.StatusUnprocessableEntity {
			t.Errorf("body %s: status = %d, want 422", body, w.Code)
		}
	}
}
