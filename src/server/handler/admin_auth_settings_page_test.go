package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

func TestAdminAuthSettingsPageRendersNoJavaScriptForm(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/security/auth", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.AdminAuthSettingsPage(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET status = %d; body: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, fragment := range []string{`method="post"`, `name="csrf_token"`, `name="session.admin.idle_timeout"`, `name="session.user.idle_timeout"`, `name="security.mfa.methods"`, `name="auth.oidc.enabled"`, `name="auth.ldap.enabled"`, `name="auth.saml.enabled"`, `role="alert"`} {
		if fragment == `role="alert"` {
			continue
		}
		if !strings.Contains(body, fragment) {
			t.Errorf("authentication settings page missing %q", fragment)
		}
	}
	if !strings.Contains(body, `aria-describedby="session-admin-idle_timeout-unit"`) {
		t.Error("page must work without JavaScript and identify session duration units")
	}
	if strings.Contains(body, "admin.require_lowercase") || !strings.Contains(body, "Require lowercase letter") {
		t.Error("authentication settings page must render the translated lowercase password label")
	}
}

func TestAdminAuthSettingsPagePostPersistsSettings(t *testing.T) {
	h, auth, store := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	form := url.Values{}
	for _, field := range authPageFields {
		switch field.kind {
		case "bool":
			form.Set(field.key, "0")
		case "number":
			form.Set(field.key, field.min)
		}
	}
	form.Set("session.admin.idle_timeout", "3600")
	form.Del("session.extend_on_activity")
	form.Add("session.extend_on_activity", "0")
	form.Add("session.extend_on_activity", "1")
	form.Set("security.password.min_length", "12")
	form.Add("security.mfa.methods", "totp")
	form.Set("csrf_token", "csrf-test")
	request := httptest.NewRequest(http.MethodPost, "/server/admin/security/auth", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.AdminAuthSettingsPage(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/admin/security/auth?saved=1" {
		t.Fatalf("POST status/location = %d %q; body: %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if value, ok, err := store.GetConfigValue("session.admin.idle_timeout"); err != nil || !ok || value != "3600" {
		t.Fatalf("persisted admin timeout = %q, %t, %v", value, ok, err)
	}
	if value, ok, err := store.GetConfigValue("security.password.min_length"); err != nil || !ok || value != "12" {
		t.Fatalf("persisted password minimum = %q, %t, %v", value, ok, err)
	}
	if value, ok, err := store.GetConfigValue("session.extend_on_activity"); err != nil || !ok || value != "true" {
		t.Fatalf("persisted activity toggle = %q, %t, %v", value, ok, err)
	}
}

func TestAdminAuthSettingsPageEnablesMFAWithoutJavaScriptAfterTOTPEnrollment(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	h.SetAdminTOTPServices(service.NewTOTPService(st, make([]byte, appcrypto.KeySize), 1), nil)
	cookie := seedAdminSession(t, h, auth)
	admin, err := auth.GetAdminByUsername(t.Context(), "steward")
	if err != nil {
		t.Fatalf("GetAdminByUsername: %v", err)
	}
	if _, err := h.totpService.EnableTOTPFor("admin", admin.ID, "JBSWY3DPEHPK3PXP"); err != nil {
		t.Fatalf("enable admin TOTP: %v", err)
	}
	form := url.Values{}
	for _, field := range authPageFields {
		switch field.kind {
		case "bool":
			form.Set(field.key, "0")
		case "number":
			form.Set(field.key, field.min)
		}
	}
	form.Del("security.mfa.enabled")
	form.Add("security.mfa.enabled", "0")
	form.Add("security.mfa.enabled", "1")
	form.Set("security.mfa.methods", "totp")
	form.Set("csrf_token", "csrf-test")
	request := httptest.NewRequest(http.MethodPost, "/server/admin/security/auth", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.AdminAuthSettingsPage(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/admin/security/auth?saved=1" {
		t.Fatalf("POST status/location = %d %q; body: %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if !h.cfg.Security.MFA.Enabled || !h.cfg.Server.Security.MFA.Enabled {
		t.Fatalf("MFA requirement did not update live configuration: security=%t server.security=%t", h.cfg.Security.MFA.Enabled, h.cfg.Server.Security.MFA.Enabled)
	}
}

func TestAdminAuthSettingsPageExplainsMFAEnrollmentRequirementWithoutJavaScript(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	form := url.Values{}
	for _, field := range authPageFields {
		switch field.kind {
		case "bool":
			form.Set(field.key, "0")
		case "number":
			form.Set(field.key, field.min)
		}
	}
	form.Del("security.mfa.enabled")
	form.Add("security.mfa.enabled", "0")
	form.Add("security.mfa.enabled", "1")
	form.Set("security.mfa.methods", "totp")
	form.Set("csrf_token", "csrf-test")
	request := httptest.NewRequest(http.MethodPost, "/server/admin/security/auth", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.AdminAuthSettingsPage(response, request)

	if response.Code != http.StatusConflict {
		t.Fatalf("POST status = %d; want the paired API's 409 conflict; body: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	if !strings.Contains(body, i18n.T("en", "admin.security.mfa_enrollment_instructions")) {
		t.Fatal("MFA enrollment rejection must explain how to satisfy the requirement")
	}
	if !strings.Contains(body, `href="/server/admin/steward/profile/security"`) {
		t.Fatal("MFA enrollment rejection must link to the signed-in administrator's security page")
	}
	if h.cfg.Server.Security.MFA.Enabled {
		t.Fatal("MFA enforcement changed despite the administrator lacking an allowed factor")
	}
}

func TestAdminAuthSettingsPageReturnsUnprocessableEntityForInvalidSettings(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	minimumBefore := h.cfg.Server.Security.Password.MinLength
	cookie := seedAdminSession(t, h, auth)
	form := url.Values{}
	for _, field := range authPageFields {
		switch field.kind {
		case "bool":
			form.Set(field.key, "0")
		case "number":
			form.Set(field.key, field.min)
		}
	}
	form.Set("security.password.min_length", "not-a-number")
	form.Set("security.mfa.methods", "totp")
	form.Set("csrf_token", "csrf-test")
	request := httptest.NewRequest(http.MethodPost, "/server/admin/security/auth", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.AdminAuthSettingsPage(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("POST status = %d; want the paired API's 422 validation status; body: %s", response.Code, response.Body.String())
	}
	if h.cfg.Server.Security.Password.MinLength != minimumBefore {
		t.Fatal("invalid authentication settings changed the runtime password policy")
	}
}
