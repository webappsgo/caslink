package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
)

func TestAPIAdminAnnouncementsReadsAndPersistsValidatedConfiguration(t *testing.T) {
	h := &AdminHandler{cfg: config.DefaultConfig(), configDir: t.TempDir()}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/announcements", strings.NewReader(`{"announcements":{"messages":[{"id":"maintenance","type":"warning","title":"Maintenance","message":"Planned work","start":"2026-12-02T00:00:00Z","end":"2026-12-03T00:00:00Z","dismissible":true}]}}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APIAdminAnnouncements(response, request)
	if response.Code != http.StatusOK || len(h.cfg.Announcements.Messages) != 1 {
		t.Fatalf("PATCH status = %d, config = %#v, body = %s", response.Code, h.cfg.Announcements, response.Body.String())
	}
	get := httptest.NewRecorder()
	h.APIAdminAnnouncements(get, httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/announcements", nil))
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Announcements config.AnnouncementsConfig `json:"announcements"`
		} `json:"data"`
	}
	if err := json.Unmarshal(get.Body.Bytes(), &envelope); err != nil || !envelope.OK || len(envelope.Data.Announcements.Messages) != 1 {
		t.Fatalf("GET response = %#v, err = %v, body = %s", envelope, err, get.Body.String())
	}
}

func TestAPIAdminAnnouncementsLocalizesValidationErrors(t *testing.T) {
	h := &AdminHandler{cfg: config.DefaultConfig(), configDir: t.TempDir()}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/announcements?lang=fr", strings.NewReader(`{"announcements":{"messages":[{"id":"bad id"}]}}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.APIAdminAnnouncements)).ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, body=%s", response.Code, response.Body.String())
	}
	want := i18n.T("fr", "announcements.invalid")
	if !strings.Contains(response.Body.String(), want) {
		t.Fatalf("French API error missing translated message %q: %s", want, response.Body.String())
	}
}

func TestAPIAdminAnnouncementsRejectsLegacyWrapperAndInvalidID(t *testing.T) {
	h := &AdminHandler{cfg: config.DefaultConfig(), configDir: t.TempDir()}
	legacy := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/announcements", strings.NewReader(`{"web":{"announcements":{"messages":[]}}}`))
	legacy.Header.Set("Content-Type", "application/json")
	legacyResponse := httptest.NewRecorder()
	h.APIAdminAnnouncements(legacyResponse, legacy)
	if legacyResponse.Code != http.StatusBadRequest {
		t.Fatalf("legacy wrapper status=%d body=%s", legacyResponse.Code, legacyResponse.Body.String())
	}

	invalidID := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/announcements", strings.NewReader(`{"announcements":{"messages":[{"id":"Bad_ID","type":"warning","title":"Maintenance","message":"Planned work","start":"2026-12-02T00:00:00Z","end":"2026-12-03T00:00:00Z","dismissible":true}]}}`))
	invalidID.Header.Set("Content-Type", "application/json")
	invalidResponse := httptest.NewRecorder()
	h.APIAdminAnnouncements(invalidResponse, invalidID)
	if invalidResponse.Code != http.StatusUnprocessableEntity || len(h.cfg.Announcements.Messages) != 0 {
		t.Fatalf("invalid ID status=%d config=%+v body=%s", invalidResponse.Code, h.cfg.Announcements, invalidResponse.Body.String())
	}
}

func TestDismissAnnouncementAppendsCookieAndRedirects(t *testing.T) {
	h := &AdminHandler{}
	req := httptest.NewRequest("POST", "/server/announcements/dismiss", strings.NewReader("id=planned-maintenance"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Referer", "https://example.test/status")
	req.Host = "example.test"
	req.AddCookie(&http.Cookie{Name: "dismissed_announcements", Value: "existing"})
	rec := httptest.NewRecorder()
	h.DismissAnnouncement(rec, req)
	if rec.Code != 303 {
		t.Fatalf("status=%d want 303", rec.Code)
	}
	if rec.Header().Get("Location") != "https://example.test/status" {
		t.Fatalf("redirect=%q", rec.Header().Get("Location"))
	}
	var dismissed string
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == "dismissed_announcements" {
			dismissed, _ = url.QueryUnescape(cookie.Value)
			if cookie.HttpOnly || cookie.Path != "/" {
				t.Fatalf("cookie attributes are unsafe: %#v", cookie)
			}
		}
	}
	if dismissed != "existing,planned-maintenance" {
		t.Fatalf("dismissed=%q", dismissed)
	}
}

func TestActiveAnnouncementsFiltersScheduleAndDismissedCookie(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Announcements.Messages = []config.AnnouncementConfig{
		{ID: "active", Type: "warning", Title: "Maintenance", Message: "Planned work", Dismissible: true},
		{ID: "future", Type: "info", Title: "Future", Message: "Later", Start: "2999-01-01T00:00:00Z"},
	}
	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(&http.Cookie{Name: "dismissed_announcements", Value: "active"})
	if visible := activeAnnouncements(cfg, req); len(visible) != 0 {
		t.Fatalf("dismissed and future notices rendered: %#v", visible)
	}
	req = httptest.NewRequest("GET", "/", nil)
	visible := activeAnnouncements(cfg, req)
	if len(visible) != 1 || visible[0].ID != "active" || visible[0].Role != "alert" || !visible[0].Dismissible {
		t.Fatalf("active notice view=%#v", visible)
	}
}

func TestDismissAnnouncementRejectsInvalidIDAndExternalRedirect(t *testing.T) {
	h := &AdminHandler{}
	bad := httptest.NewRequest("POST", "/server/announcements/dismiss?lang=fr", strings.NewReader("id=../../admin"))
	bad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badRecorder := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.DismissAnnouncement)).ServeHTTP(badRecorder, bad)
	if badRecorder.Code != 400 {
		t.Fatalf("invalid id status=%d", badRecorder.Code)
	}
	if want := i18n.T("fr", "errors.bad_request"); !strings.Contains(badRecorder.Body.String(), want) {
		t.Fatalf("French dismissal error missing translated message %q: %s", want, badRecorder.Body.String())
	}
	req := httptest.NewRequest("POST", "/server/announcements/dismiss", strings.NewReader("id=notice-1"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Referer", "https://attacker.test/")
	rec := httptest.NewRecorder()
	h.DismissAnnouncement(rec, req)
	if rec.Code != 303 || rec.Header().Get("Location") != "/" {
		t.Fatalf("external referer was not rejected: status=%d location=%q", rec.Code, rec.Header().Get("Location"))
	}
}
