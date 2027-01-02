package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/config"
)

func TestAdminTrackingPageRendersLocalizedNoJSSettingsAndPreview(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	h.cfg.Server.Tracking = config.TrackingConfig{Type: "matomo", ID: "1", URL: "https://stats.example.test/?token=qztracking123&keep=yes"}
	cookie := seedAdminSession(t, h, auth)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/tracking", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.AdminTracking(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || strings.Contains(body, "%!") {
		t.Fatalf("status=%d malformed=%v body=%s", response.Code, strings.Contains(body, "%!"), body)
	}
	for _, fragment := range []string{`name="csrf_token"`, `name="type"`, `name="id"`, `name="url"`, "Test connection", "Generated tracking markup preview", "/server/tracking.js"} {
		if !strings.Contains(body, fragment) {
			t.Errorf("tracking settings page missing %q", fragment)
		}
	}
	if strings.Contains(body, "qztracking123") {
		t.Fatal("tracking settings page exposed a sensitive URL query")
	}
	if !strings.Contains(body, "keep=yes") {
		t.Fatal("tracking settings page removed an unrelated URL query")
	}
}

func TestAdminTrackingSavePersistsValidatedProvider(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	request := httptest.NewRequest(http.MethodPost, "/server/admin/tracking", strings.NewReader("type=matomo&id=1&url=https%3A%2F%2Fstats.example.test"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	h.AdminTrackingSave(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("save status=%d body=%s", response.Code, response.Body.String())
	}
	if h.cfg.Server.Tracking.Type != "matomo" || h.cfg.Server.Tracking.ID != "1" {
		t.Fatalf("tracking config not updated: %+v", h.cfg.Server.Tracking)
	}
	reloaded, err := config.LoadServerConfigFromDir(h.configDir)
	if err != nil {
		t.Fatalf("reload configuration: %v", err)
	}
	if reloaded.Server.Tracking.Type != "matomo" || reloaded.Server.Tracking.URL != "https://stats.example.test" {
		t.Fatalf("tracking config not persisted: %+v", reloaded.Server.Tracking)
	}
}

func TestAPIAdminTrackingRejectsUnknownFieldsAndPersistsValidConfig(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	bad := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/tracking", strings.NewReader(`{"type":"google","id":"G-ABC123","unexpected":true}`))
	bad.Header.Set("Content-Type", "application/json")
	badResponse := httptest.NewRecorder()
	h.APIAdminTracking(badResponse, bad)
	if badResponse.Code != http.StatusBadRequest {
		t.Fatalf("unknown field status=%d body=%s", badResponse.Code, badResponse.Body.String())
	}
	good := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/tracking", strings.NewReader(`{"type":"google","id":"G-ABC123"}`))
	good.Header.Set("Content-Type", "application/json")
	goodResponse := httptest.NewRecorder()
	h.APIAdminTracking(goodResponse, good)
	if goodResponse.Code != http.StatusOK || h.cfg.Server.Tracking.Type != "google" {
		t.Fatalf("valid tracking update status=%d body=%s cfg=%+v", goodResponse.Code, goodResponse.Body.String(), h.cfg.Server.Tracking)
	}
}
