package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/config"
)

func TestAdminSecuritySettingsAPIUsesCompleteNestedContract(t *testing.T) {
	h, _, store := newAdminTestHandler(t)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/security/settings", nil)
	response := httptest.NewRecorder()
	h.AdminSecuritySettingsAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET status = %d; body: %s", response.Code, response.Body.String())
	}
	var getBody struct {
		OK   bool `json:"ok"`
		Data struct {
			Settings map[string]any `json:"settings"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &getBody); err != nil || !getBody.OK {
		t.Fatalf("decode GET response: %v; body: %s", err, response.Body.String())
	}
	for _, key := range []string{"server", "limit", "security", "web"} {
		if _, ok := getBody.Data.Settings[key]; !ok {
			t.Errorf("GET settings missing section %q", key)
		}
	}
	var updatedRateLimit int
	h.updateRateLimit = func(policy config.RateLimitConfig) { updatedRateLimit = policy.Read.Requests }
	patch := `{"limit":{"read":{"requests":240},"global_burst":120},"security":{"account_lockout":{"soft_lock_duration":180}},"web":{"hsts":{"max_age_seconds":31536000}}}`
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/security/settings", strings.NewReader(patch))
	response = httptest.NewRecorder()
	h.AdminSecuritySettingsAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("PATCH status = %d; body: %s", response.Code, response.Body.String())
	}
	if updatedRateLimit != 240 || h.cfg.RateLimit.Read.Requests != 240 {
		t.Fatalf("runtime read limit = %d, callback = %d; want 240", h.cfg.RateLimit.Read.Requests, updatedRateLimit)
	}
	if h.cfg.RateLimit.GlobalBurst != 120 {
		t.Fatalf("runtime global burst = %d; want 120", h.cfg.RateLimit.GlobalBurst)
	}
	if h.cfg.Server.Security.AccountLockout.SoftLockDuration != "3m0s" {
		t.Fatalf("runtime lockout duration = %q; want 3m0s", h.cfg.Server.Security.AccountLockout.SoftLockDuration)
	}
	if h.cfg.Web.HSTS.MaxAgeSeconds != 31536000 {
		t.Fatalf("runtime HSTS max age = %d; want 31536000", h.cfg.Web.HSTS.MaxAgeSeconds)
	}
	if value, ok, err := store.GetConfigValue("security.account_lockout.soft_lock_duration"); err != nil || !ok || value != "3m0s" {
		t.Fatalf("stored duration = %q, %t, %v", value, ok, err)
	}
}

func TestSecurityStoredBooleanUsesSharedConfigParser(t *testing.T) {
	for _, test := range []struct {
		value string
		want  bool
	}{
		{value: "yes", want: true},
		{value: "ON", want: true},
		{value: "no", want: false},
	} {
		value, err := securityStoredValue("web.csp.enabled", test.value)
		if err != nil || value != test.want {
			t.Errorf("securityStoredValue(%q) = %v, %v; want %t", test.value, value, err, test.want)
		}
	}
	if _, err := securityStoredValue("web.csp.enabled", "invalid"); err == nil {
		t.Fatal("securityStoredValue accepted an invalid boolean")
	}
}

func TestAdminSecuritySettingsAPIPartialPatchAndValidation(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	tests := []struct {
		name string
		body string
		want int
	}{
		{name: "unknown field", body: `{"web":{"csrf":{"enabled":false}}}`, want: http.StatusBadRequest},
		{name: "out of range", body: `{"limit":{"read":{"window":86401}}}`, want: http.StatusUnprocessableEntity},
		{name: "invalid duration type", body: `{"security":{"account_lockout":{"soft_lock_window":"15m"}}}`, want: http.StatusUnprocessableEntity},
		{name: "invalid CORS origin", body: `{"web":{"cors":"javascript:alert(1)"}}`, want: http.StatusUnprocessableEntity},
		{name: "bad JSON", body: `{"web":`, want: http.StatusBadRequest},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/security/settings", strings.NewReader(test.body))
			response := httptest.NewRecorder()
			h.AdminSecuritySettingsAPI(response, request)
			if response.Code != test.want {
				t.Fatalf("PATCH status = %d; want %d; body: %s", response.Code, test.want, response.Body.String())
			}
		})
	}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/security/settings", strings.NewReader(`{"web":{"csp":{"enabled":false}}}`))
	response := httptest.NewRecorder()
	h.AdminSecuritySettingsAPI(response, request)
	if response.Code != http.StatusOK || h.cfg.Web.CSP.Enabled {
		t.Fatalf("partial PATCH status/config = %d/%t; body: %s", response.Code, h.cfg.Web.CSP.Enabled, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/security/settings", strings.NewReader(`{"web":{"cors":"fqdn,remote,https://client.example"}}`))
	response = httptest.NewRecorder()
	h.AdminSecuritySettingsAPI(response, request)
	if response.Code != http.StatusOK || h.cfg.Web.CORS != "fqdn,remote,https://client.example" {
		t.Fatalf("valid CORS PATCH status/config = %d/%q; body: %s", response.Code, h.cfg.Web.CORS, response.Body.String())
	}
}
