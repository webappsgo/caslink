package handler

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/common/i18n"
)

func complianceDashboardTestCopy() complianceDashboardCopy {
	return complianceDashboardCopy{
		Title: "Compliance dashboard", Description: "Implementation checklist, not certification.",
		StandardsHeading: "Enabled standards", StandardColumn: "Standard", StateColumn: "State",
		ScoreColumn: "Score", PassColumn: "Pass", PartialColumn: "Partial", FailColumn: "Fail",
		Enabled: "Enabled", Disabled: "Disabled", NotAssessed: "Not assessed",
		AssessmentNotice: "Assessment data is not available.", IssuesHeading: "Issues",
		FindingIDColumn: "Control", SeverityColumn: "Severity", EvidenceColumn: "Evidence",
		RemediationColumn: "Remediation", NoFindings: "No findings.", RequestsHeading: "Data requests",
		RequestTypeColumn: "Type", RequestStateColumn: "Status", RequestedColumn: "Requested",
		NoRequests: "No data requests.", BreachesHeading: "Breach log", BreachColumn: "Breach",
		BreachStateColumn: "Status", DetectedColumn: "Detected", NoBreaches: "No breaches.",
		ReportsHeading: "Reports", ReportTypeColumn: "Type", GeneratedColumn: "Generated",
		ReportSizeColumn: "Size", DownloadColumn: "Download", Download: "Download report",
		GenerateReport: "Generate report", ReportAll: "All",
		NoReports: "No reports.", UpcomingHeading: "Upcoming", UpcomingEventColumn: "Event",
		DueColumn: "Due", DetailsColumn: "Details", NoUpcoming: "No upcoming events.",
		Unavailable: "This section is unavailable.", ScoreAccessibleLabel: "Score for",
		LongIdentifierAccessible: "Request ID",
	}
}

func TestRenderComplianceDashboardShowsAllSectionsAndEscapesRecords(t *testing.T) {
	score := 73
	view := complianceDashboardView{
		Copy:            complianceDashboardTestCopy(),
		AssessmentReady: true,
		RequestsReady:   true,
		BreachesReady:   true,
		ReportsReady:    true,
		ReportAction:    "/server/admin/compliance/report",
		UpcomingReady:   true,
		Standards: []complianceDashboardStandard{{
			Name: "gdpr", Enabled: true, Score: &score, Pass: "12,847", Partial: "2", Fail: "1",
			Findings: []complianceDashboardFinding{{ID: "gdpr/Password policy", Severity: "high", Evidence: "<script>alert(1)</script>", Remediation: "Use a stronger policy"}},
		}},
		Findings: []complianceDashboardFinding{{ID: "gdpr/Password policy", Severity: "high", Evidence: "<script>alert(1)</script>", Remediation: "Use a stronger policy"}},
		Requests: []complianceDashboardRequest{{ID: "req-123", Kind: "export", Status: "ready", RequestedAt: "2026-11-30"}},
		Breaches: []complianceDashboardBreach{{ID: "breach-123", Status: "open", Detected: "January 05, 2026 at 14:03:07 UTC", UpdatedAt: "January 05, 2026 at 14:03:07 UTC"}},
		Reports:  []complianceDashboardReport{{Type: "gdpr", GeneratedAt: "January 05, 2026 at 14:03:07 UTC", Size: "1 kilobyte", DownloadURL: "/server/admin/compliance/reports/report-123"}},
		Upcoming: []complianceDashboardUpcoming{{Title: "Certificate renewal", DueAt: "2026-12-01", Description: "TLS certificate"}},
	}

	content, err := renderComplianceDashboard(view)
	if err != nil {
		t.Fatalf("render dashboard: %v", err)
	}
	body := string(content)
	if strings.Contains(body, "<main") {
		t.Fatal("compliance content must rely on the shared admin main landmark")
	}
	for _, expected := range []string{
		"Enabled standards", "Issues", "Data requests", "Breach log", "Reports", "Upcoming",
		"gdpr", "73%", "12,847", "req-123", "breach-123", "January 05, 2026 at 14:03:07 UTC", "1 kilobyte", "Download report", "Certificate renewal",
		"&lt;script&gt;alert(1)&lt;/script&gt;",
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("rendered dashboard missing %q", expected)
		}
	}
	if strings.Contains(body, "<script>alert(1)</script>") {
		t.Fatal("dashboard rendered untrusted evidence as HTML")
	}
}

func TestRenderComplianceDashboardDistinguishesUnavailableAndEmptySections(t *testing.T) {
	view := complianceDashboardView{
		Copy: complianceDashboardTestCopy(),
		Standards: []complianceDashboardStandard{
			{Name: "gdpr", Enabled: true},
			{Name: "ccpa", Enabled: false},
		},
		AssessmentReady: false,
		RequestsReady:   true,
		BreachesReady:   true,
		ReportsReady:    true,
		UpcomingReady:   true,
	}

	content, err := renderComplianceDashboard(view)
	if err != nil {
		t.Fatalf("render dashboard: %v", err)
	}
	body := string(content)
	for _, expected := range []string{
		"Assessment data is not available.", "Not assessed", "This section is unavailable.",
		"No data requests.", "No breaches.", "No reports.", "No upcoming events.",
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("rendered dashboard missing state %q", expected)
		}
	}
}

func TestConfigComplianceRendersAdminPageWithAssessmentAndReportForm(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	h.cfg.Server.Compliance.GDPR = true
	cookie := seedAdminSession(t, h, auth)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/compliance", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.ConfigCompliance(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, expected := range []string{
		"Compliance dashboard", "Enabled standards", "Score",
		"Outstanding issues", "Data requests", "Breach log", "Reports", "Upcoming",
		`href="/server/admin/compliance"`,
		`action="/server/admin/compliance/standards"`,
		`action="/server/admin/compliance/report"`,
		`name="csrf_token"`,
		"Enable",
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("compliance page is missing %q", expected)
		}
	}
	frenchRequest := httptest.NewRequest(http.MethodGet, "/server/admin/compliance?lang=fr", nil)
	frenchRequest.AddCookie(cookie)
	frenchResponse := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.ConfigCompliance)).ServeHTTP(frenchResponse, frenchRequest)
	if frenchResponse.Code != http.StatusOK || !strings.Contains(frenchResponse.Body.String(), i18n.T("fr", "admin.compliance_dashboard.report_breach")) || strings.Contains(frenchResponse.Body.String(), "Report a breach") {
		t.Fatalf("French compliance page status=%d body=%s", frenchResponse.Code, frenchResponse.Body.String())
	}
}

func TestConfigComplianceShowsCanonicalPrivacyCleanupFailure(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	if _, err := st.UsersDB.ExecContext(t.Context(), `INSERT INTO privacy_requests(id,kind,user_id,subject_ref,status,active_key,error_code,created_at,updated_at,run_after) VALUES(?,?,?,?,?,?,?,?,?,?)`, "privacy-request-1", "delete", nil, "opaque-subject", "processing", "opaque-subject:delete:privacy-request-1", "cleanup_failed", int64(1770450000), int64(1770450000), int64(1770450000)); err != nil {
		t.Fatal(err)
	}
	cookie := seedAdminSession(t, h, auth)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/compliance", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.ConfigCompliance(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", response.Code, response.Body.String())
	}
	for _, expected := range []string{"privacy-request-1", "deletion", "processing (cleanup_failed)"} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("compliance dashboard missing privacy request detail %q", expected)
		}
	}
}

func TestConfigComplianceStandardSavePersistsAndRedirects(t *testing.T) {
	configDir := t.TempDir()
	h, _, _ := newAdminTestHandler(t)
	h.configDir = configDir
	request := httptest.NewRequest(http.MethodPost, "/server/admin/compliance/standards", strings.NewReader("standard=gdpr&enabled=true"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	h.ConfigComplianceStandardSave(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303: %s", response.Code, response.Body.String())
	}
	if response.Header().Get("Location") != "/server/admin/compliance" {
		t.Fatalf("redirect = %q", response.Header().Get("Location"))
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
}

func TestConfigComplianceStandardSaveRejectsUnknownStandard(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	request := httptest.NewRequest(http.MethodPost, "/server/admin/compliance/standards", strings.NewReader("standard=unknown&enabled=true"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	h.ConfigComplianceStandardSave(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422", response.Code)
	}
}

func TestConfigComplianceStandardSaveRejectsMalformedForm(t *testing.T) {
	for _, form := range []string{
		"standard=gdpr&enabled=yes",
		"standard=gdpr&standard=ccpa&enabled=true",
		"standard=gdpr&enabled=true&enabled=false",
	} {
		h, _, _ := newAdminTestHandler(t)
		request := httptest.NewRequest(http.MethodPost, "/server/admin/compliance/standards", strings.NewReader(form))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		h.ConfigComplianceStandardSave(response, request)
		if response.Code != http.StatusUnprocessableEntity {
			t.Errorf("form %q: status = %d, want 422", form, response.Code)
		}
	}
}
