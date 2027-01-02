package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/server/service"
)

func TestAPIComplianceBreachReportDownloadsRedactedJSONAndMarkdown(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	h.cfg.Server.Compliance.GDPR = true
	if _, err := st.UsersDB.ExecContext(t.Context(), `INSERT INTO users (username,email,password_hash,email_verified,use_account_email) VALUES (?,?,?,?,?)`,
		"private-user", "private-user@example.test", "unused", true, true); err != nil {
		t.Fatalf("insert report identity: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	breach, err := h.breachService.Create(t.Context(), service.BreachCreate{
		Severity: "high", Type: "data exposure", Summary: "Issue for private-user", Description: "Contact private-user@example.test from 10.1.2.3; see /etc/passwd and https://reports.example.test/view?token=report-secret",
		OccurredAt: now.Add(-time.Hour), DiscoveredAt: now, DetectionMethod: "manual", AffectedData: []string{"email"},
		AffectedCount: 2, Compliance: h.cfg.Server.Compliance, Containment: "private-user secured the service",
	}, nil, "system", "", "")
	if err != nil {
		t.Fatalf("create breach: %v", err)
	}
	requestReport := func(format string, handler http.HandlerFunc) *httptest.ResponseRecorder {
		t.Helper()
		path := "/api/v1/server/admin/compliance/breaches/" + breach.ID + "/report?authority=gdpr"
		if format != "" {
			path += "&format=" + format
		}
		routeContext := chi.NewRouteContext()
		routeContext.URLParams.Add("breach_id", breach.ID)
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
		response := httptest.NewRecorder()
		handler(response, request)
		return response
	}
	jsonReport := requestReport("", h.APIComplianceBreachReport)
	if jsonReport.Code != http.StatusOK || jsonReport.Header().Get("Content-Type") != "application/json; charset=utf-8" || !strings.Contains(jsonReport.Header().Get("Content-Disposition"), ".json") {
		t.Fatalf("JSON report response = status %d, headers %#v, body %s", jsonReport.Code, jsonReport.Header(), jsonReport.Body.String())
	}
	var report map[string]any
	if err := json.Unmarshal(jsonReport.Body.Bytes(), &report); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	for _, key := range []string{"breach_id", "standard", "generated_at", "severity", "type", "summary", "description", "occurred_at", "discovered_at", "notify_deadline", "affected_count", "affected_data", "containment", "root_cause", "remediation", "notification_counts", "timeline"} {
		if _, ok := report[key]; !ok {
			t.Errorf("report omits required field %q: %s", key, jsonReport.Body.String())
		}
	}
	for _, secret := range []string{"private-user", "private-user@example.test", "10.1.2.3", "/etc/passwd", "report-secret"} {
		if strings.Contains(jsonReport.Body.String(), secret) {
			t.Fatalf("report output exposed %q: %s", secret, jsonReport.Body.String())
		}
	}
	markdownReport := requestReport("md", h.APIComplianceBreachReport)
	if markdownReport.Code != http.StatusOK || markdownReport.Header().Get("Content-Type") != "text/markdown; charset=utf-8" || !strings.Contains(markdownReport.Body.String(), "# Authority report:") {
		t.Fatalf("Markdown report response = status %d, body %s", markdownReport.Code, markdownReport.Body.String())
	}
	for _, secret := range []string{"private-user", "private-user@example.test", "10.1.2.3", "/etc/passwd", "report-secret"} {
		if strings.Contains(markdownReport.Body.String(), secret) {
			t.Fatalf("Markdown report exposed %q: %s", secret, markdownReport.Body.String())
		}
	}
	generatedAt, err := time.Parse(time.RFC3339Nano, report["generated_at"].(string))
	if err != nil || !strings.Contains(markdownReport.Body.String(), "Generated at: "+requestTimestamp(httptest.NewRequest(http.MethodGet, "/", nil), generatedAt)) {
		t.Fatalf("Markdown report did not humanize its timestamp: %s", markdownReport.Body.String())
	}
	events, _, err := service.NewAuditService(st).ListEvents(t.Context(), 1, 20)
	if err != nil {
		t.Fatalf("read report audit event: %v", err)
	}
	found := false
	for _, event := range events {
		if event.Action == "compliance.breach_report_generated" && event.Resource == breach.ID && strings.Contains(event.Details, "standard=gdpr format=json") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("report generation audit event missing: %#v", events)
	}
}

func TestComplianceBreachReportRejectsDisabledAuthorityAndServesHTMLDownload(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	now := time.Now().UTC()
	breach, err := h.breachService.Create(t.Context(), service.BreachCreate{
		Severity: "low", Type: "policy", Summary: "Test", Description: "Test",
		OccurredAt: now.Add(-time.Minute), DiscoveredAt: now, DetectionMethod: "manual", AffectedData: []string{"email"},
		Compliance: h.cfg.Server.Compliance,
	}, nil, "system", "", "")
	if err != nil {
		t.Fatalf("create breach: %v", err)
	}
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("breach_id", breach.ID)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/compliance/breaches/"+breach.ID+"/report?authority=gdpr", nil)
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	response := httptest.NewRecorder()
	h.APIComplianceBreachReport(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "AUTHORITY_NOT_ENABLED") {
		t.Fatalf("disabled authority response = %d: %s", response.Code, response.Body.String())
	}
	h.cfg.Server.Compliance.GDPR = true
	htmlRequest := httptest.NewRequest(http.MethodGet, "/server/admin/compliance/breaches/"+breach.ID+"/report?authority=gdpr&format=md", nil)
	htmlRequest = htmlRequest.WithContext(context.WithValue(htmlRequest.Context(), chi.RouteCtxKey, routeContext))
	htmlResponse := httptest.NewRecorder()
	h.AdminComplianceBreachReport(htmlResponse, htmlRequest)
	if htmlResponse.Code != http.StatusOK || !strings.Contains(htmlResponse.Header().Get("Content-Disposition"), ".md") {
		t.Fatalf("HTML download response = %d, headers %#v, body %s", htmlResponse.Code, htmlResponse.Header(), htmlResponse.Body.String())
	}
}
