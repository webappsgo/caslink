package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/config"
)

func TestAdminContactPageRendersAndSavesWithoutJavaScript(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	getRequest := httptest.NewRequest(http.MethodGet, "/server/admin/pages/contact", nil)
	getRequest.AddCookie(cookie)
	getResponse := httptest.NewRecorder()
	h.AdminContactPage(getResponse, getRequest)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), `method="post"`) || !strings.Contains(getResponse.Body.String(), `name="action" value="test"`) {
		t.Fatalf("GET status=%d body=%s", getResponse.Code, getResponse.Body.String())
	}

	form := url.Values{
		"enabled":          {"false", "true"},
		"recipient_email":  {"reports@example.test"},
		"captcha":          {"hcaptcha"},
		"captcha_site_key": {"site-key"},
		"success_message":  {"Report received."},
		"action":           {"save"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/pages/contact", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.AdminContactPageSave(response, request)
	if response.Code != http.StatusSeeOther || !h.cfg.Server.Pages.Contact.Enabled || h.cfg.Server.Contact.General.Email != "reports@example.test" {
		t.Fatalf("POST status=%d contact=%+v body=%s", response.Code, h.cfg.Server.Pages.Contact, response.Body.String())
	}
	if location := response.Header().Get("Location"); location != "/server/admin/pages/contact?saved=1" {
		t.Fatalf("redirect=%q", location)
	}
}

func TestAdminContactPageRejectsInvalidSettingsAndUnconfiguredTestEmail(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	post := func(values url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/server/admin/pages/contact", strings.NewReader(values.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		h.AdminContactPageSave(w, r)
		return w
	}
	invalid := post(url.Values{"recipient_email": {"invalid"}, "captcha": {"simple"}, "action": {"save"}})
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid settings status=%d", invalid.Code)
	}
	test := post(url.Values{"recipient_email": {"reports@example.test"}, "captcha": {"simple"}, "action": {"test"}})
	if test.Code != http.StatusOK || !strings.Contains(test.Body.String(), "Test email could not be sent.") {
		t.Fatalf("unconfigured test email status=%d body=%s", test.Code, test.Body.String())
	}
}

func TestAPIAdminContactPageReadsAndPersistsSettings(t *testing.T) {
	configDir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Server.Pages.Contact.CaptchaSecretKey = "must-not-be-returned"
	h := &AdminHandler{cfg: cfg, configDir: configDir}
	get := httptest.NewRecorder()
	h.APIAdminContactPage(get, httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/pages/contact", nil))
	if get.Code != http.StatusOK || strings.Contains(get.Body.String(), "must-not-be-returned") || strings.Contains(get.Body.String(), "captcha_secret_key") {
		t.Fatalf("GET exposed a secret or failed: status=%d body=%s", get.Code, get.Body.String())
	}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/pages/contact", strings.NewReader(`{"enabled":false,"recipient_email":"reports@example.com","captcha":"simple","captcha_site_key":"","success_message":"Received"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APIAdminContactPage(response, request)
	if response.Code != http.StatusOK || cfg.Server.Pages.Contact.Enabled || cfg.Server.Pages.Contact.SuccessMessage != "Received" || cfg.Server.Contact.General.Email != "reports@example.com" || cfg.Server.Pages.Contact.CaptchaSecretKey != "must-not-be-returned" {
		t.Fatalf("PATCH status=%d settings=%+v contact=%+v body=%s", response.Code, cfg.Server.Pages.Contact, cfg.Server.Contact.General, response.Body.String())
	}
	reloaded, err := config.LoadServerConfigFromDir(configDir)
	if err != nil {
		t.Fatalf("reload configuration: %v", err)
	}
	if reloaded.Server.Pages.Contact.Enabled || reloaded.Server.Pages.Contact.SuccessMessage != "Received" || reloaded.Server.Contact.General.Email != "reports@example.com" {
		t.Fatalf("persisted contact settings mismatch: pages=%+v contact=%+v", reloaded.Server.Pages.Contact, reloaded.Server.Contact.General)
	}
}

func TestAPIAdminContactPageRejectsInvalidCaptchaProvider(t *testing.T) {
	h := &AdminHandler{cfg: config.DefaultConfig(), configDir: t.TempDir()}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/pages/contact", strings.NewReader(`{"enabled":true,"recipient_email":"","captcha":"unsupported","captcha_site_key":"","success_message":""}`))
	response := httptest.NewRecorder()
	h.APIAdminContactPage(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status=%d, want 400; body=%s", response.Code, response.Body.String())
	}
}

func TestAPIAdminContactPageResponseHasExpectedFields(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Pages.Contact.Enabled = false
	h := &AdminHandler{cfg: cfg, configDir: t.TempDir()}
	response := httptest.NewRecorder()
	h.APIAdminContactPage(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/pages/contact", nil))
	var payload struct {
		OK   bool `json:"ok"`
		Data struct {
			Enabled bool `json:"enabled"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil || !payload.OK || payload.Data.Enabled {
		t.Fatalf("GET payload=%+v error=%v", payload, err)
	}
}
