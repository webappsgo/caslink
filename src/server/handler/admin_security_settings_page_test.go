package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestAdminSecuritySettingsPageRendersAndSavesWithoutJavaScript(t *testing.T) {
	h, auth, store := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/security/settings", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.AdminSecuritySettingsPage(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET status = %d; body: %s", response.Code, response.Body.String())
	}
	for _, fragment := range []string{`method="post"`, `name="security.account_lockout.soft_lock_attempts"`, `name="security.ip_block.enabled"`} {
		if !strings.Contains(response.Body.String(), fragment) {
			t.Errorf("security settings page missing %q", fragment)
		}
	}
	form := url.Values{
		"security.account_lockout.soft_lock_attempts":      {"5"},
		"security.account_lockout.soft_lock_window":        {"15m"},
		"security.account_lockout.soft_lock_duration":      {"15m"},
		"security.account_lockout.hard_lock_attempts":      {"10"},
		"security.account_lockout.hard_lock_window":        {"1h"},
		"security.account_lockout.hard_lock_duration":      {"1h"},
		"security.account_lockout.permanent_lock_attempts": {"15"},
		"security.account_lockout.permanent_lock_window":   {"24h"},
		"security.ip_block.enabled":                        {"true"},
		"security.ip_block.escalation":                     {"true"},
		"security.ip_block.first_duration":                 {"1h"},
		"security.ip_block.max_duration":                   {"168h"},
	}
	request = httptest.NewRequest(http.MethodPost, "/server/admin/security/settings", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response = httptest.NewRecorder()
	h.AdminSecuritySettingsPage(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/admin/security/settings?saved=1" {
		t.Fatalf("POST status/location = %d %q; body: %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if value, ok, err := store.GetConfigValue("security.account_lockout.soft_lock_attempts"); err != nil || !ok || value != "5" {
		t.Fatalf("persisted soft lock attempts = %q, %t, %v", value, ok, err)
	}
}
