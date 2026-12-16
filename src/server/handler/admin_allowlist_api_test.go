package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/common/i18n"
)

func TestAPIAllowlistCanonicalCRUDAndCheck(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	post := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/security/allowlist", strings.NewReader(`{"cidr":"192.0.2.7","description":"monitor"}`))
	post.AddCookie(cookie)
	created := httptest.NewRecorder()
	h.APIAllowlist(created, post)
	if created.Code != http.StatusCreated {
		t.Fatalf("create status = %d, body=%s", created.Code, created.Body.String())
	}
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			ID          string `json:"id"`
			CIDR        string `json:"cidr"`
			Description string `json:"description"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.Data.ID != "MTkyLjAuMi43LzMy" || result.Data.CIDR != "192.0.2.7/32" || result.Data.Description != "monitor" {
		t.Fatalf("unexpected create response: %+v", result)
	}
	allowed, err := auth.IsAllowlistedIP("192.0.2.7")
	if err != nil || !allowed {
		t.Fatalf("allowlisted lookup = %v, err=%v", allowed, err)
	}
	duplicate := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/security/allowlist", strings.NewReader(`{"cidr":"192.0.2.7/32"}`))
	duplicate.AddCookie(cookie)
	duplicateResponse := httptest.NewRecorder()
	h.APIAllowlist(duplicateResponse, duplicate)
	if duplicateResponse.Code != http.StatusConflict {
		t.Fatalf("duplicate status = %d, want %d", duplicateResponse.Code, http.StatusConflict)
	}
}

func TestAPIAllowlistErrorsAreLocalized(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, h.authService)
	request := httptest.NewRequest(http.MethodDelete, "/api/v1/server/admin/security/allowlist/invalid?lang=fr", nil)
	request.AddCookie(cookie)
	handler := i18n.LanguageMiddleware(http.HandlerFunc(h.APIAllowlist))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	want := i18n.T("fr", "errors.bad_request")
	if !strings.Contains(response.Body.String(), want) {
		t.Fatalf("French allowlist error %q missing: %s", want, response.Body.String())
	}
}

func TestNormalizeAllowlistCIDRRejectsBroadAndMasksNetwork(t *testing.T) {
	if _, err := normalizeAllowlistCIDR("10.0.0.0/7"); err == nil {
		t.Fatal("broad IPv4 range was accepted")
	}
	got, err := normalizeAllowlistCIDR("192.0.2.9/24")
	if err != nil || got != "192.0.2.0/24" {
		t.Fatalf("normalizeAllowlistCIDR = %q, err=%v", got, err)
	}
}
