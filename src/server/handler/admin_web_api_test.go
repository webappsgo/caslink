package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service/securitykey"
)

func TestValidateRobotsSettings(t *testing.T) {
	for _, test := range []struct {
		name     string
		settings adminRobotsSettings
		valid    bool
	}{
		{"defaults", adminRobotsSettings{Allow: []string{"/", "/api"}, Deny: []string{"/server/{admin_path}"}}, true},
		{"relative", adminRobotsSettings{Allow: []string{"api"}}, false},
		{"line break", adminRobotsSettings{Deny: []string{"/private\nAllow: /"}}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := validateRobotsSettings(test.settings)
			if (err == nil) != test.valid {
				t.Fatalf("validateRobotsSettings() error = %v, valid = %v", err, test.valid)
			}
		})
	}
}

func TestValidateSecuritySettings(t *testing.T) {
	valid := adminSecuritySettings{Contact: []string{"mailto:security@example.com", "https://example.com/report"}, Expires: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
	if err := validateSecuritySettings(valid); err != nil {
		t.Fatalf("valid security settings rejected: %v", err)
	}
	valid.Contact = []string{"https://example.com\nPolicy: https://evil.example"}
	if err := validateSecuritySettings(valid); err == nil {
		t.Fatal("line-broken contact was accepted")
	}
	valid.Contact = []string{"mailto:not-an-email"}
	if err := validateSecuritySettings(valid); err == nil {
		t.Fatal("invalid mail contact was accepted")
	}
}

func TestAPIAdminWebPreviewUsesServerRenderer(t *testing.T) {
	h := &AdminHandler{cfg: config.DefaultConfig()}
	h.SetWellKnownPreviewFunc(func(r *http.Request, name string) ([]byte, string, error) {
		if name != "security.txt" || r.Host != "public.example" {
			t.Fatalf("preview callback got name=%q host=%q", name, r.Host)
		}
		return []byte("Contact: https://public.example/report\n"), "text/plain; charset=utf-8", nil
	})
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/preview", nil)
	r.Host = "public.example"
	h.APIAdminWebSecurityPreview(w, r)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/plain; charset=utf-8" || !strings.Contains(w.Body.String(), "public.example") {
		t.Fatalf("preview response status=%d content-type=%q body=%q", w.Code, w.Header().Get("Content-Type"), w.Body.String())
	}
}

func TestAdminWebAPIsReportPGPKeypairAvailabilityWithoutToggle(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	manager, err := securitykey.NewManager(t.TempDir(), []byte("admin-well-known-pgp-test-secret-32-bytes"), nil)
	if err != nil {
		t.Fatalf("create PGP manager: %v", err)
	}
	h.SetPGPManager(manager)

	check := func(wantAvailable bool) {
		t.Helper()
		webResponse := httptest.NewRecorder()
		h.APIAdminWeb(webResponse, httptest.NewRequest(http.MethodGet, "/api/v1/admin/web", nil))
		if webResponse.Code != http.StatusOK {
			t.Fatalf("admin web API status=%d body=%s", webResponse.Code, webResponse.Body.String())
		}
		var webPayload struct {
			Data struct {
				Security map[string]json.RawMessage `json:"security"`
				Server   struct {
					WellKnown map[string]bool `json:"well_known"`
				} `json:"server"`
			} `json:"data"`
		}
		if err := json.Unmarshal(webResponse.Body.Bytes(), &webPayload); err != nil {
			t.Fatalf("decode admin web API response: %v", err)
		}
		if _, exists := webPayload.Data.Security["publish_pgp_key"]; exists {
			t.Fatal("admin web API still exposes a separate PGP publication toggle")
		}
		if got := webPayload.Data.Server.WellKnown["pgp-key.asc"]; got != wantAvailable {
			t.Fatalf("admin web API PGP availability=%t, want %t", got, wantAvailable)
		}

		wellKnownResponse := httptest.NewRecorder()
		h.APIAdminWellKnown(wellKnownResponse, httptest.NewRequest(http.MethodGet, "/api/v1/admin/web/well-known", nil))
		if wellKnownResponse.Code != http.StatusOK {
			t.Fatalf("well-known API status=%d body=%s", wellKnownResponse.Code, wellKnownResponse.Body.String())
		}
		var wellKnownPayload struct {
			Data struct {
				Entries []struct {
					Name    string `json:"name"`
					Enabled bool   `json:"enabled"`
				} `json:"entries"`
			} `json:"data"`
		}
		if err := json.Unmarshal(wellKnownResponse.Body.Bytes(), &wellKnownPayload); err != nil {
			t.Fatalf("decode well-known API response: %v", err)
		}
		foundPGPEntry := false
		for _, entry := range wellKnownPayload.Data.Entries {
			if entry.Name == "pgp-key.asc" && entry.Enabled != wantAvailable {
				t.Fatalf("well-known API PGP availability=%t, want %t", entry.Enabled, wantAvailable)
			}
			if entry.Name == "pgp-key.asc" {
				foundPGPEntry = true
			}
		}
		if !foundPGPEntry {
			t.Fatal("well-known API response omitted the PGP entry")
		}
	}

	check(false)
	if _, err := manager.Generate(t.Context(), "caslink admin well-known test"); err != nil {
		t.Fatalf("generate PGP key: %v", err)
	}
	check(true)
}

func TestSaveAdminWebSettingsPersistsCanonicalPrivacySignalKeys(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	settings := h.currentAdminWebSettings()
	settings.Healthz.RootAlias = true
	settings.Headers.HonorGPC = false
	settings.Headers.HonorDNT = true
	if err := h.saveAdminWebSettings(settings); err != nil {
		t.Fatalf("save admin web settings: %v", err)
	}
	if !h.cfg.Healthz.RootAlias || h.cfg.Web.Headers.HonorGPC || !h.cfg.Web.Headers.HonorDNT {
		t.Fatalf("saved privacy signal settings not applied: %+v", h.cfg.Web.Headers)
	}
	loaded, err := config.LoadServerConfigFromDir(h.configDir)
	if err != nil {
		t.Fatalf("load persisted admin web settings: %v", err)
	}
	if !loaded.Healthz.RootAlias || loaded.Web.Headers.HonorGPC || !loaded.Web.Headers.HonorDNT {
		t.Fatalf("persisted privacy signal settings = %+v", loaded.Web.Headers)
	}
}

func TestAPIAdminWebAcceptsCanonicalPrivacySignalKeys(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	r := httptest.NewRequest(http.MethodPatch, "/api/v1/admin/web", strings.NewReader(`{"healthz":{"root_alias":true},"headers":{"honor_gpc":false,"honor_dnt":true}}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.APIAdminWeb(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("PATCH /admin/web status=%d body=%s", w.Code, w.Body.String())
	}
	if !h.cfg.Healthz.RootAlias || h.cfg.Web.Headers.HonorGPC || !h.cfg.Web.Headers.HonorDNT {
		t.Fatalf("API did not apply privacy signal settings: %+v", h.cfg.Web.Headers)
	}
}

func TestAPIAdminWebRejectsClearSiteDataConfiguration(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	r := httptest.NewRequest(http.MethodPatch, "/api/v1/admin/web", strings.NewReader(`{"headers":{"clear_site_data_on_logout":false}}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.APIAdminWeb(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("PATCH with a project-defined constant status=%d body=%s, want 400", w.Code, w.Body.String())
	}
}

func TestAPIAdminWebRejectsRemovedThemeSettings(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	r := httptest.NewRequest(http.MethodPatch, "/api/v1/admin/web", strings.NewReader(`{"ui":{"theme":"light","accent":"#123456"}}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.APIAdminWeb(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("PATCH with removed web.ui fields status=%d body=%s, want 400", w.Code, w.Body.String())
	}
}

func TestAPIAdminWebReturnsOnlyCanonicalPrivacySignalSettings(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	w := httptest.NewRecorder()
	h.APIAdminWeb(w, httptest.NewRequest(http.MethodGet, "/api/v1/admin/web", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /admin/web status=%d body=%s", w.Code, w.Body.String())
	}
	var response struct {
		Data struct {
			Headers map[string]any `json:"headers"`
			UI      any            `json:"ui"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode /admin/web response: %v", err)
	}
	if response.Data.Headers["honor_gpc"] != true || response.Data.Headers["honor_dnt"] != false || response.Data.UI != nil {
		t.Fatalf("web settings response has stale or missing settings: %+v", response.Data)
	}
	for key := range response.Data.Headers {
		if strings.HasPrefix(key, "clear_site_data_") || key == "honor_sec_gpc" {
			t.Fatalf("web settings response contains removed key %q", key)
		}
	}
}

func TestConfigWebWellKnownIsReadOnlyAndRendersMetadata(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	adminCookie := seedAdminSession(t, h, auth)
	get := httptest.NewRequest(http.MethodGet, "/server/admin/web/well-known", nil)
	get.AddCookie(adminCookie)
	page := httptest.NewRecorder()
	h.ConfigWebWellKnown(page, get)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "security.txt") || !strings.Contains(page.Body.String(), "Source") || !strings.Contains(page.Body.String(), "Status") {
		t.Fatalf("well-known metadata status=%d body=%s", page.Code, page.Body.String())
	}
	if strings.Contains(page.Body.String(), `action="/server/admin/web/well-known"`) || strings.Contains(page.Body.String(), `id="well-known-contact"`) || strings.Contains(page.Body.String(), `id="well-known-expires"`) {
		t.Fatal("read-only well-known page rendered a mutation form")
	}
	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/web/well-known", strings.NewReader(`{"contact":["mailto:changed@example.test"]}`))
	patch.AddCookie(adminCookie)
	api := httptest.NewRecorder()
	h.APIAdminWellKnown(api, patch)
	if api.Code != http.StatusMethodNotAllowed {
		t.Fatalf("well-known metadata PATCH status=%d body=%s, want 405", api.Code, api.Body.String())
	}
}
