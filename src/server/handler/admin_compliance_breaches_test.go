package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

func TestAdminComplianceBreachesRendersLocalizedEmptyState(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/compliance/breaches?lang=fr", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.AdminComplianceBreaches)).ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("empty compliance breach list status = %d: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, expected := range []string{
		`class="empty-state"`,
		`class="empty-state-icon"`,
		i18n.T("fr", "admin.compliance_breaches.empty_title"),
		i18n.T("fr", "admin.compliance_breaches.empty_message"),
		`href="#breach-report"`,
		i18n.T("fr", "admin.compliance_breaches.report"),
		`id="breach-report"`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("French empty compliance breach list missing %q: %s", expected, body)
		}
	}
	if strings.Contains(body, `class="data-table"`) {
		t.Fatal("empty compliance breach list rendered a blank table")
	}
}

func TestAdminComplianceBreachPagesLocalizeFormsAndStates(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	now := time.Now().UTC()
	breach, err := h.breachService.Create(t.Context(), service.BreachCreate{
		Severity: "high", Type: "data exposure", Summary: "Localization test", Description: "French detail",
		OccurredAt: now.Add(-time.Hour), DiscoveredAt: now, DetectionMethod: "manual", AffectedData: []string{"email"},
	}, nil, "system", "", "")
	if err != nil {
		t.Fatal(err)
	}
	listRequest := httptest.NewRequest(http.MethodGet, "/server/admin/compliance/breaches?lang=fr", nil)
	listRequest.AddCookie(cookie)
	listResponse := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.AdminComplianceBreaches)).ServeHTTP(listResponse, listRequest)
	listBody := listResponse.Body.String()
	for _, expected := range []string{
		i18n.T("fr", "admin.compliance_breaches.title"),
		i18n.T("fr", "admin.compliance_breaches.severity"),
		i18n.T("fr", "admin.compliance_breaches.detection_method"),
		i18n.T("fr", "admin.compliance_breaches.status_detected"),
		i18n.T("fr", "admin.compliance_breaches.severity_high"),
		`name="csrf_token"`,
	} {
		if !strings.Contains(listBody, expected) {
			t.Errorf("French breach list is missing %q: %s", expected, listBody)
		}
	}
	if !strings.Contains(listBody, `name="containment" maxlength="5000"`) {
		t.Fatal("breach creation form does not preserve its 5000-character containment limit")
	}
	if strings.Contains(listBody, "Breach Management") || strings.Contains(listBody, "Detection method") || strings.Contains(listBody, "Report breach") {
		t.Fatalf("French breach list contains English copy: %s", listBody)
	}
	detailRequest := withChiParam(httptest.NewRequest(http.MethodGet, "/server/admin/compliance/breaches/"+breach.ID+"?lang=fr", nil), "breach_id", breach.ID)
	detailRequest.AddCookie(cookie)
	detailResponse := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.AdminComplianceBreach)).ServeHTTP(detailResponse, detailRequest)
	detailBody := detailResponse.Body.String()
	for _, expected := range []string{
		i18n.T("fr", "admin.compliance_breaches.detail_title"),
		i18n.T("fr", "admin.compliance_breaches.status_detected"),
		i18n.T("fr", "admin.compliance_breaches.severity_high"),
		i18n.T("fr", "admin.compliance_breaches.action_investigate"),
		i18n.T("fr", "admin.compliance_breaches.root_cause"),
	} {
		if !strings.Contains(detailBody, expected) {
			t.Errorf("French breach detail is missing %q: %s", expected, detailBody)
		}
	}
	if !strings.Contains(detailBody, `name="containment" maxlength="4000"`) {
		t.Fatal("breach update form does not enforce AI.md's 4000-character note limit")
	}
}

func TestAdminComplianceBreachDetailSanitizesPublicViewValues(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	now := time.Now().UTC()
	breach, err := h.breachService.Create(t.Context(), service.BreachCreate{
		Severity: "high", Type: "data exposure", Summary: "Report https://example.test/?token=qzsecret123&keep=yes from 10.0.0.8",
		Description: "Stored at /etc/caslink and accessed from 192.168.1.5", OccurredAt: now.Add(-time.Hour),
		DiscoveredAt: now, DetectionMethod: "manual", AffectedData: []string{"email https://example.test/?api_key=qzkey123&keep=yes"},
	}, nil, "system", "", "")
	if err != nil {
		t.Fatal(err)
	}
	request := withChiParam(httptest.NewRequest(http.MethodGet, "/server/admin/compliance/breaches/"+breach.ID, nil), "breach_id", breach.ID)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.AdminComplianceBreach(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("breach detail status = %d: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, secret := range []string{"qzsecret123", "qzkey123", "10.0.0.8", "192.168.1.5", "/etc/caslink"} {
		if strings.Contains(body, secret) {
			t.Errorf("breach detail exposed %q: %s", secret, body)
		}
	}
	if !strings.Contains(body, "https://example.test/?") || !strings.Contains(body, "keep=yes") || !strings.Contains(body, "[redacted]") {
		t.Fatalf("breach detail omitted safe context or sanitizer markers: %s", body)
	}
}

func TestAPIComplianceBreachNotifyPersistsDeliveryFailureWithoutIdentity(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	if _, err := st.UsersDB.ExecContext(t.Context(), `INSERT INTO users (username,email,password_hash,email_verified,use_account_email) VALUES (?,?,?,?,?)`,
		"notify-user", "notify@example.test", "unused", true, true); err != nil {
		t.Fatalf("insert recipient: %v", err)
	}
	now := time.Now().UTC()
	breach, err := h.breachService.Create(t.Context(), service.BreachCreate{
		Severity: "high", Type: "data exposure", Summary: "Integration test", Description: "Test breach",
		OccurredAt: now.Add(-time.Hour), DiscoveredAt: now, DetectionMethod: "manual", AffectedData: []string{"email"},
	}, nil, "system", "", "")
	if err != nil {
		t.Fatalf("create breach: %v", err)
	}
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("breach_id", breach.ID)
	routeContext.URLParams.Add("action", "notify")
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/compliance/breaches/"+breach.ID+"/notify", nil)
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	response := httptest.NewRecorder()
	h.APIComplianceBreachAction(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("notify status = %d, want 200: %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "notify@example.test") {
		t.Fatalf("notify response exposed recipient identity: %s", response.Body.String())
	}
	updated, err := h.breachService.Get(t.Context(), breach.ID)
	if err != nil {
		t.Fatalf("read updated breach: %v", err)
	}
	if updated.Status != service.BreachNotifying {
		t.Fatalf("breach status = %q, want notifying", updated.Status)
	}
	_, _, counts, err := h.breachService.Affected(t.Context(), breach.ID)
	if err != nil {
		t.Fatalf("read delivery counts: %v", err)
	}
	if counts != (service.BreachNotificationCounts{Failed: 1}) {
		t.Fatalf("delivery counts = %#v, want one failed delivery", counts)
	}
}
