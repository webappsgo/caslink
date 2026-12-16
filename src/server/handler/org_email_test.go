package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

type recordingOrgEmailVerifier struct{ link string }

func (m *recordingOrgEmailVerifier) SendEmailVerification(_, link string, _ ...string) error {
	m.link = link
	return nil
}

func orgEmailRequest(method, target, slug string, user *service.User, body string) *http.Request {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("slug", slug)
	rctx.URLParams.Add("token", "")
	ctx := context.WithValue(r.Context(), chi.RouteCtxKey, rctx)
	if user != nil {
		ctx = context.WithValue(ctx, UserContextKey, user)
	}
	return r.WithContext(ctx)
}

func TestOrgEmailVerificationAPIAndOneShotConfirmation(t *testing.T) {
	h, orgs, auth, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, auth, "org-email-owner", "owner@caslink.test")
	org, err := orgs.CreateOrganization(context.Background(), owner.ID, "Email Settings", "email-settings")
	if err != nil {
		t.Fatal(err)
	}
	mailer := &recordingOrgEmailVerifier{}
	h.SetOrganizationEmailVerifier(mailer)

	get := httptest.NewRecorder()
	h.APIOrgEmailRead(get, orgEmailRequest(http.MethodGet, "/api/v1/orgs/email-settings/email", org.Slug, owner, ""))
	if get.Code != http.StatusOK {
		t.Fatalf("GET status = %d, body %s", get.Code, get.Body)
	}

	invalid := httptest.NewRecorder()
	h.APIOrgEmail(invalid, orgEmailRequest(http.MethodPut, "/api/v1/orgs/email-settings/email", org.Slug, owner, `{"email":"not-an-email"}`))
	if invalid.Code != http.StatusBadRequest || mailer.link != "" {
		t.Fatalf("invalid PUT status = %d, sent link %q", invalid.Code, mailer.link)
	}

	put := httptest.NewRecorder()
	h.APIOrgEmail(put, orgEmailRequest(http.MethodPut, "/api/v1/orgs/email-settings/email", org.Slug, owner, `{"email":"org@caslink.test"}`))
	if put.Code != http.StatusAccepted || !strings.Contains(put.Body.String(), `"pending_verification"`) {
		t.Fatalf("PUT status = %d, body %s", put.Code, put.Body)
	}
	if strings.Contains(put.Body.String(), mailer.link) || mailer.link == "" {
		t.Fatalf("verification link leaked or was not sent: response=%s link=%q", put.Body, mailer.link)
	}
	settings, err := orgs.GetOrgEmailSettings(context.Background(), org.ID)
	if err != nil || settings.Email != "" || !settings.Pending {
		t.Fatalf("pending settings = %#v, err %v", settings, err)
	}
	parsed, err := url.Parse(mailer.link)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(strings.Trim(parsed.Path, "/"), "/")
	token := parts[len(parts)-1]
	verifyGet := httptest.NewRecorder()
	verifyRequest := httptest.NewRequest(http.MethodGet, parsed.Path, nil)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("slug", org.Slug)
	rctx.URLParams.Add("token", token)
	h.OrgEmailVerify(verifyGet, verifyRequest.WithContext(context.WithValue(verifyRequest.Context(), chi.RouteCtxKey, rctx)))
	if verifyGet.Code != http.StatusOK {
		t.Fatalf("verification GET status = %d", verifyGet.Code)
	}
	verifyPost := httptest.NewRecorder()
	verifyRequest = httptest.NewRequest(http.MethodPost, parsed.Path, nil)
	verifyPostCtx := chi.NewRouteContext()
	verifyPostCtx.URLParams.Add("slug", org.Slug)
	verifyPostCtx.URLParams.Add("token", token)
	h.OrgEmailVerify(verifyPost, verifyRequest.WithContext(context.WithValue(verifyRequest.Context(), chi.RouteCtxKey, verifyPostCtx)))
	if verifyPost.Code != http.StatusSeeOther {
		t.Fatalf("verification POST status = %d", verifyPost.Code)
	}
	settings, err = orgs.GetOrgEmailSettings(context.Background(), org.ID)
	if err != nil || settings.Email != "org@caslink.test" || !settings.Verified || settings.Pending {
		t.Fatalf("verified settings = %#v, err %v", settings, err)
	}
}

func TestOrgEmailPreferencesAPIRequiresFullKnownBooleanObject(t *testing.T) {
	h, orgs, auth, st := newOrgTestHandler(t)
	h.SetOrgAuditService(service.NewOrgAuditService(st))
	owner := registerTestUser(t, auth, "org-email-prefs-owner", "prefs-owner@caslink.test")
	org, err := orgs.CreateOrganization(context.Background(), owner.ID, "Email Preferences", "email-prefs")
	if err != nil {
		t.Fatal(err)
	}
	get := httptest.NewRecorder()
	h.APIOrgEmailPreferences(get, orgEmailRequest(http.MethodGet, "/api/v1/orgs/email-prefs/email/preferences", org.Slug, owner, ""))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"use_owner_email": false`) || !strings.Contains(get.Body.String(), `"notify_activity_summary": false`) {
		t.Fatalf("GET preferences status=%d body=%s", get.Code, get.Body)
	}
	body := `{"use_owner_email":true,"notify_new_member":false,"notify_member_leave":true,"notify_role_change":false,"notify_token_activity":true,"notify_activity_summary":true,"notify_billing":false}`
	put := httptest.NewRecorder()
	h.APIOrgEmailPreferences(put, orgEmailRequest(http.MethodPut, "/api/v1/orgs/email-prefs/email/preferences", org.Slug, owner, body))
	if put.Code != http.StatusOK || !strings.Contains(put.Body.String(), `"notify_activity_summary": true`) {
		t.Fatalf("PUT preferences status=%d body=%s", put.Code, put.Body)
	}
	prefs, err := orgs.GetOrgEmailPreferences(context.Background(), org.ID)
	if err != nil || !prefs.UseOwnerEmail || prefs.NotifyNewMember || !prefs.NotifyMemberLeave || prefs.NotifyRoleChange || !prefs.NotifyTokenActivity || !prefs.NotifyActivitySummary || prefs.NotifyBilling {
		t.Fatalf("saved preferences=%#v err=%v", prefs, err)
	}
	for _, invalidBody := range []string{
		`{"use_owner_email":true}`,
		`{"use_owner_email":true,"notify_new_member":false,"notify_member_leave":true,"notify_role_change":false,"notify_token_activity":true,"notify_activity_summary":true,"notify_billing":false,"security_alerts":false}`,
		`{"use_owner_email":"yes","notify_new_member":false,"notify_member_leave":true,"notify_role_change":false,"notify_token_activity":true,"notify_activity_summary":true,"notify_billing":false}`,
		`{"use_owner_email":null,"notify_new_member":false,"notify_member_leave":true,"notify_role_change":false,"notify_token_activity":true,"notify_activity_summary":true,"notify_billing":false}`,
	} {
		response := httptest.NewRecorder()
		h.APIOrgEmailPreferences(response, orgEmailRequest(http.MethodPut, "/api/v1/orgs/email-prefs/email/preferences", org.Slug, owner, invalidBody))
		if response.Code != http.StatusBadRequest {
			t.Errorf("PUT invalid body %s status=%d body=%s", invalidBody, response.Code, response.Body)
		}
	}
	events, _, err := service.NewOrgAuditService(st).List(context.Background(), org.ID, 1, 20)
	if err != nil || len(events) != 1 || events[0].Action != "org.email_preferences_changed" {
		t.Fatalf("audit events=%#v err=%v", events, err)
	}
}

func TestAPIOrgEmailPreferencesLocalizesValidationError(t *testing.T) {
	h, orgs, auth, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, auth, "org-email-localized-owner", "localized-owner@caslink.test")
	org, err := orgs.CreateOrganization(context.Background(), owner.ID, "Localized Email", "localized-email")
	if err != nil {
		t.Fatal(err)
	}
	request := orgEmailRequest(http.MethodPut, "/api/v1/orgs/localized-email/email/preferences?lang=fr", org.Slug, owner, "{")
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.APIOrgEmailPreferences)).ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body=%s", response.Code, response.Body.String())
	}
	want := i18n.T("fr", "errors.bad_request")
	if !strings.Contains(response.Body.String(), want) {
		t.Fatalf("French API error missing translated message %q: %s", want, response.Body.String())
	}
}

func TestOrgEmailPreferencesFormTreatsMissingCheckboxesAsFalse(t *testing.T) {
	h, orgs, auth, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, auth, "org-email-form-owner", "form-owner@caslink.test")
	org, err := orgs.CreateOrganization(context.Background(), owner.ID, "Email Form", "email-form")
	if err != nil {
		t.Fatal(err)
	}
	request := orgEmailRequest(http.MethodPost, "/orgs/email-form/email/preferences", org.Slug, owner, "notify_new_member=1&notify_billing=1")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	h.OrgEmailPreferencesAction(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/orgs/email-form/email" {
		t.Fatalf("POST preferences status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body)
	}
	prefs, err := orgs.GetOrgEmailPreferences(context.Background(), org.ID)
	if err != nil || prefs.UseOwnerEmail || !prefs.NotifyNewMember || prefs.NotifyMemberLeave || prefs.NotifyRoleChange || prefs.NotifyTokenActivity || prefs.NotifyActivitySummary || !prefs.NotifyBilling {
		t.Fatalf("saved form preferences=%#v err=%v", prefs, err)
	}
}
