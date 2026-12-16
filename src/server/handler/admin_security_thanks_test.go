package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestAdminSecurityThanksRequiresAdminAndUpdatesPublicCredit(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	if _, err := st.ServerDB.ExecContext(context.Background(), `INSERT INTO security_thanks(tracking_id,credit,severity,disclosed_on,handle,credit_pref) VALUES(?,?,?,?,?,?)`, "sec_0123456789abcdef", "researcher-one", "high", "2026-12-01", "researcher-one", "handle"); err != nil {
		t.Fatal(err)
	}
	unauthorized := httptest.NewRecorder()
	h.AdminSecurityThanks(unauthorized, httptest.NewRequest(http.MethodGet, "/server/admin/security/thanks", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated page status = %d, want 401", unauthorized.Code)
	}

	cookie := seedAdminSession(t, h, auth)
	pageRequest := securityFeatureRequest(http.MethodGet, "/server/admin/security/thanks?sort=severity", cookie)
	page := httptest.NewRecorder()
	h.AdminSecurityThanks(page, pageRequest)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "researcher-one") || !strings.Contains(page.Body.String(), "name=\"csrf_token\"") || !strings.Contains(page.Body.String(), `class="page-lead"`) || !strings.Contains(page.Body.String(), `aria-labelledby="security-researcher-acknowledgments-title"`) {
		t.Fatalf("admin acknowledgments page status=%d body=%s", page.Code, page.Body.String())
	}

	form := url.Values{
		"csrf_token":  {"test-csrf"},
		"tracking_id": {"sec_0123456789abcdef"},
		"visible":     {"false"},
		"credit":      {"researcher-two"},
		"handle":      {"researcher-two"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/security/thanks?sort=severity", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.AdminSecurityThanksSave(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/admin/security/thanks?sort=severity" {
		t.Fatalf("save status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	publicEntries, err := st.ListSecurityThanks()
	if err != nil || len(publicEntries) != 0 {
		t.Fatalf("hidden acknowledgment was still public: entries=%v err=%v", publicEntries, err)
	}
	adminEntries, err := st.ListAdminSecurityThanks("disclosed_on")
	if err != nil || len(adminEntries) != 1 || adminEntries[0].Visible || adminEntries[0].Credit != "researcher-two" || adminEntries[0].Handle != "researcher-two" {
		t.Fatalf("edited acknowledgment = %+v, err=%v", adminEntries, err)
	}
}

func TestAdminSecurityThanksCannotChangeAnonymousCreditPreference(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	if _, err := st.ServerDB.ExecContext(context.Background(), `INSERT INTO security_thanks(tracking_id,credit,severity,disclosed_on,handle,credit_pref) VALUES(?,?,?,?,?,?)`, "sec_0123456789abcdef", "Anonymous Researcher #1", "high", "2026-12-01", "", "anon"); err != nil {
		t.Fatal(err)
	}
	cookie := seedAdminSession(t, h, auth)
	form := url.Values{"tracking_id": {"sec_0123456789abcdef"}, "visible": {"false"}, "credit": {"Jane Doe"}}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/security/thanks", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.AdminSecurityThanksSave(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("anonymous credit edit status=%d, want 422", response.Code)
	}
	entries, err := st.ListAdminSecurityThanks("disclosed_on")
	if err != nil || len(entries) != 1 || entries[0].Credit != "Anonymous Researcher #1" || !entries[0].Visible {
		t.Fatalf("anonymous acknowledgment changed: %+v err=%v", entries, err)
	}
}

func TestAdminSecurityThanksRejectsInvalidFields(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	form := url.Values{"tracking_id": {"sec_0123456789abcdef"}, "visible": {"true"}, "credit": {""}, "unexpected": {"ignored"}}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/security/thanks", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.AdminSecurityThanksSave(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unexpected field status=%d, want 400", response.Code)
	}
}

func TestAdminSecurityThanksRejectsAmbiguousVisibility(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	for _, values := range [][]string{{"true"}, {"false", "false"}, {"true", "false"}} {
		form := url.Values{"tracking_id": {"sec_0123456789abcdef"}, "visible": values, "credit": {"Researcher One"}}
		request := httptest.NewRequest(http.MethodPost, "/server/admin/security/thanks", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(cookie)
		response := httptest.NewRecorder()
		h.AdminSecurityThanksSave(response, request)
		if response.Code != http.StatusBadRequest {
			t.Errorf("visibility values %v status=%d, want 400", values, response.Code)
		}
	}
}
