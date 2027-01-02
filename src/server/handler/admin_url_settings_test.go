package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
)

func TestAdminURLSettingsSavePersistsAndRefreshesResolver(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	form := "csrf_token=test&url_detection.learning=0&url_detection.learning=true&url_detection.min_samples=5&url_detection.sample_window=10m&url_detection.log_changes=0&url_detection.live_reload=0&url_detection.live_reload=true&public_origin=https%3A%2F%2Flinks.example.com"
	r := httptest.NewRequest(http.MethodPost, "/server/admin/url", strings.NewReader(form))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.AdminURLSettingsSave(w, r)
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "saved=1") {
		t.Fatalf("save response = %d, location=%q", w.Code, w.Header().Get("Location"))
	}
	if h.cfg.Server.URLDetection.MinSamples != 5 || h.cfg.Server.PublicOrigin != "https://links.example.com" || !h.cfg.Server.URLDetection.Learning || h.cfg.Server.URLDetection.LogChanges {
		t.Fatalf("settings were not applied: %+v", h.cfg.Server)
	}
}

func TestAPIAdminURLSettingsPartialPatchAndValidation(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/url/settings", strings.NewReader(`{"url_detection":{"min_samples":6}}`))
	response := httptest.NewRecorder()
	h.APIAdminURLSettings(response, request)
	if response.Code != http.StatusOK || h.cfg.Server.URLDetection.MinSamples != 6 || !h.cfg.Server.URLDetection.Learning {
		t.Fatalf("partial PATCH response=%d body=%s config=%+v", response.Code, response.Body.String(), h.cfg.Server.URLDetection)
	}
	invalid := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/url/settings", strings.NewReader(`{"public_origin":"http://example.com"}`))
	badResponse := httptest.NewRecorder()
	h.APIAdminURLSettings(badResponse, invalid)
	if badResponse.Code != http.StatusUnprocessableEntity || !strings.Contains(badResponse.Body.String(), "server.public_origin") {
		t.Fatalf("invalid origin response=%d body=%s", badResponse.Code, badResponse.Body.String())
	}
}

func TestAdminURLSettingsShowsHTTPOriginWarningUntilHTTPSIsKnown(t *testing.T) {
	config.ConfigureLearnedOriginScheme("", "", nil)
	t.Cleanup(func() { config.ConfigureLearnedOriginScheme("", "", nil) })
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/url", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.AdminURLSettings(response, request)
	warning := i18n.T("en", "admin.url_settings.http_origin_warning")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), warning) {
		t.Fatalf("HTTP fallback warning missing: status=%d", response.Code)
	}
	config.ConfigureLearnedOriginScheme("links.example.com", "https", nil)
	response = httptest.NewRecorder()
	h.AdminURLSettings(response, request)
	if strings.Contains(response.Body.String(), warning) {
		t.Fatal("HTTP fallback warning remained after the trusted proxy reported HTTPS")
	}
	h.cfg.Server.PublicOrigin = "https://links.example.com"
	response = httptest.NewRecorder()
	h.AdminURLSettings(response, request)
	if strings.Contains(response.Body.String(), warning) {
		t.Fatal("HTTP fallback warning remained after configuring the public origin")
	}
}

func TestAdminURLSettingsLocalizesFormAndStatusValues(t *testing.T) {
	config.ConfigureLearnedOriginScheme("", "", nil)
	t.Cleanup(func() { config.ConfigureLearnedOriginScheme("", "", nil) })
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/url?lang=fr&saved=1", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.AdminURLSettings)).ServeHTTP(response, request)
	body := response.Body.String()
	for _, want := range []string{
		"Détection des URL",
		"Paramètres de détection des URL",
		"Les liens utilisent actuellement HTTP.",
		"Apprendre les origines publiques",
		`<label for="min-samples">Nombre minimal d’échantillons</label>`,
		`<label for="sample-window">Fenêtre d’échantillonnage</label>`,
		"Consigner les changements",
		"Appliquer les changements sans redémarrer",
		`<label for="public-origin">Origine publique fixe</label>`,
		`<span id="detected-domains-label">Domaines détectés</span>`,
		`aria-labelledby="detected-domains-label"`,
		`<span id="inferred-wildcard-label">Joker inféré</span>`,
		`aria-labelledby="inferred-wildcard-label"`,
		"Les paramètres de détection des URL ont été enregistrés.",
		">Enregistrer</button>",
		"—",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("localized URL settings page is missing %q", want)
		}
	}
	for _, unexpected := range []string{"URL Detection", "Links currently use HTTP.", "Minimum samples", "Inferred wildcard: {domain}", "Detected domains: {domains}"} {
		if strings.Contains(body, unexpected) {
			t.Errorf("localized URL settings page contains untranslated text %q", unexpected)
		}
	}
	errorRequest := httptest.NewRequest(http.MethodGet, "/server/admin/url?lang=fr&error=1", nil)
	errorRequest.AddCookie(cookie)
	errorResponse := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.AdminURLSettings)).ServeHTTP(errorResponse, errorRequest)
	if !strings.Contains(errorResponse.Body.String(), "Impossible d’enregistrer les paramètres de détection des URL") {
		t.Fatalf("localized URL settings error is missing: %s", errorResponse.Body.String())
	}
}

func TestValidPublicOrigin(t *testing.T) {
	for _, test := range []struct {
		value string
		valid bool
	}{
		{"https://example.com", true},
		{"http://localhost:8080", true},
		{"http://example.test", false},
		{"https://example.test/", false},
		{"https://example.test/path", false},
		{"https://user@example.test", false},
	} {
		t.Run(test.value, func(t *testing.T) {
			if got := config.IsValidPublicOrigin(test.value); got != test.valid {
				t.Fatalf("valid = %v, want %v", got, test.valid)
			}
		})
	}
}
