package handler

import (
	"encoding/json"
	"fmt"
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
	for _, field := range adminSecuritySettingFields {
		if !strings.Contains(response.Body.String(), `name="`+field.key+`"`) {
			t.Errorf("security settings page is missing complete-contract field %q", field.key)
		}
	}
	form := url.Values{}
	flatValues := make(map[string]json.RawMessage)
	securityValues, err := h.securitySettingsValues()
	if err != nil {
		t.Fatal(err)
	}
	if err := flattenSecuritySettings(securityValues, "", flatValues); err != nil {
		t.Fatal(err)
	}
	for _, field := range adminSecuritySettingFields {
		var value any
		decoder := json.NewDecoder(strings.NewReader(string(flatValues[field.key])))
		decoder.UseNumber()
		if err := decoder.Decode(&value); err != nil {
			t.Fatalf("decode default %s: %v", field.key, err)
		}
		form.Set(field.key, fmt.Sprint(value))
	}
	form.Set("security.account_lockout.soft_lock_attempts", "6")
	request = httptest.NewRequest(http.MethodPost, "/server/admin/security/settings", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response = httptest.NewRecorder()
	h.AdminSecuritySettingsPage(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/admin/security/settings?saved=1" {
		t.Fatalf("POST status/location = %d %q; body: %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if value, ok, err := store.GetConfigValue("security.account_lockout.soft_lock_attempts"); err != nil || !ok || value != "6" {
		t.Fatalf("persisted soft lock attempts = %q, %t, %v", value, ok, err)
	}
}
