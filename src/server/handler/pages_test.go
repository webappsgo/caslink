package handler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/requestprivacy"
	"github.com/webappsgo/caslink/src/server/routecontract"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/service/securitykey"
	"github.com/webappsgo/caslink/src/server/store"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

func TestPublicTorAddressExposure(t *testing.T) {
	if got := publicTorAddress(true, "abc.onion"); got != "abc.onion" {
		t.Fatalf("publicTorAddress(exposed) = %q, want address", got)
	}
	if got := publicTorAddress(false, "abc.onion"); got != "" {
		t.Fatalf("publicTorAddress(private) = %q, want empty address", got)
	}
}

func TestAdminBillingPageMetadataFollowsFeatureFlag(t *testing.T) {
	cfg := config.DefaultConfig()
	adminPath := "administration"
	containsBillingIndex := func() bool {
		for _, page := range AdminPageMetadata(cfg, adminPath) {
			if page.Path == "/server/administration/billing" {
				return true
			}
		}
		return false
	}
	if containsBillingIndex() {
		t.Fatal("billing index metadata registered while billing is disabled")
	}
	cfg.Server.Features.Billing.Enabled = true
	if !containsBillingIndex() {
		t.Fatal("billing index metadata missing while billing is enabled")
	}
}

func TestAuthPageMetadataFollowsMultiUserFeatureFlag(t *testing.T) {
	cfg := config.DefaultConfig()
	optionalPaths := map[string]bool{
		"/server/auth/register":            false,
		"/server/auth/verify/{token}":      false,
		"/server/auth/invite/user/{token}": false,
		"/server/auth/activate/{token}":    false,
	}
	assertPaths := func(wantPresent bool) {
		t.Helper()
		for path := range optionalPaths {
			found := false
			for _, page := range AuthPageMetadata(cfg, false) {
				found = found || page.Path == path
			}
			if found != wantPresent {
				t.Errorf("auth page metadata contains %s = %t, want %t", path, found, wantPresent)
			}
		}
	}
	cfg.Server.Users.Enabled = false
	assertPaths(false)
	cfg.Server.Users.Enabled = true
	assertPaths(true)
	for _, page := range AuthPageMetadata(cfg, false) {
		if page.Path == "/server/auth/invite/user/{token}" && !page.Exclude {
			t.Error("tokenized user invite page must be excluded from the sitemap")
		}
	}
}

func TestThemedErrorAndMaintenancePages(t *testing.T) {
	h := newPagesTestHandler(t)
	for _, test := range []struct {
		name   string
		status int
	}{
		{name: "bad request", status: http.StatusBadRequest},
		{name: "unauthorized", status: http.StatusUnauthorized},
		{name: "forbidden", status: http.StatusForbidden},
		{name: "not found", status: http.StatusNotFound},
		{name: "method not allowed", status: http.StatusMethodNotAllowed},
		{name: "server error", status: http.StatusInternalServerError},
		{name: "bad gateway", status: http.StatusBadGateway},
		{name: "unavailable", status: http.StatusServiceUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/missing", nil)
			w := httptest.NewRecorder()
			h.RenderError(w, r, test.status)
			if w.Code != test.status {
				t.Fatalf("RenderError() status = %d, want %d", w.Code, test.status)
			}
			if w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Header().Get("Vary"), "Accept") {
				t.Errorf("error response cache headers = %#v", w.Header())
			}
			for _, want := range []string{`class="site-header"`, "<main", "Home"} {
				if !strings.Contains(w.Body.String(), want) {
					t.Errorf("themed error page missing %q", want)
				}
			}
		})
	}
	api := httptest.NewRequest(http.MethodGet, "/api/v1/missing", nil)
	api.Header.Set("Accept", "application/json")
	jsonResponse := httptest.NewRecorder()
	h.RenderError(jsonResponse, api, http.StatusBadRequest)
	if jsonResponse.Code != http.StatusBadRequest || !strings.Contains(compactJSONForTest(t, jsonResponse.Body.String()), `"ok":false`) {
		t.Fatalf("API error response = %d %s", jsonResponse.Code, jsonResponse.Body.String())
	}

	maintenance := httptest.NewRecorder()
	h.MaintenanceDashboard(maintenance, httptest.NewRequest(http.MethodGet, "/maintenance", nil))
	if maintenance.Code != http.StatusServiceUnavailable || maintenance.Body.Len() == 0 || maintenance.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("maintenance page response = %d, headers %#v, body %q", maintenance.Code, maintenance.Header(), maintenance.Body.String())
	}
	debug := httptest.NewRecorder()
	h.DebugError500(debug, httptest.NewRequest(http.MethodGet, "/debug/error500", nil))
	if debug.Code != http.StatusInternalServerError || !strings.Contains(debug.Body.String(), "site-header") {
		t.Fatalf("debug 500 response = %d %s", debug.Code, debug.Body.String())
	}
}

func TestTrackingScriptRequiresConsentAndStaysSameOrigin(t *testing.T) {
	h := newPagesTestHandler(t)
	h.cfg.Server.Tracking = config.TrackingConfig{Type: "google", ID: "G-ABC123"}
	h.cfg.Server.Privacy.Cookies.Analytics.Enabled = true
	h.cfg.Server.BaseURL = "/app"
	pageRequest := httptest.NewRequest(http.MethodGet, "https://example.test/app/", nil)
	if data := newPageData(h.cfg, pageRequest, "Home", nil); data.TrackingTags != "" || data.TrackingNoscript != "" {
		t.Fatalf("tracking markup rendered without consent: tags=%q noscript=%q", data.TrackingTags, data.TrackingNoscript)
	}
	noConsent := httptest.NewRecorder()
	h.TrackingJS(noConsent, httptest.NewRequest(http.MethodGet, "/server/tracking.js", nil))
	if noConsent.Code != http.StatusNotFound || noConsent.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("tracking without consent status = %d, want 404", noConsent.Code)
	}
	consent := consentState{Essential: true, Analytics: true, Timestamp: time.Now().Unix()}
	encoded, err := json.Marshal(consent)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/app/server/tracking.js", nil)
	r.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(encoded))})
	pageRequest = httptest.NewRequest(http.MethodGet, "https://example.test/app/", nil)
	pageRequest.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(encoded))})
	pageData := newPageData(h.cfg, pageRequest, "Home", nil)
	if !strings.Contains(string(pageData.TrackingTags), "googletagmanager.com") || !strings.Contains(string(pageData.TrackingTags), "/app/server/tracking.js") {
		t.Fatalf("consented page tracking tags=%q", pageData.TrackingTags)
	}
	w := httptest.NewRecorder()
	h.TrackingJS(w, r)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/javascript; charset=utf-8" || w.Header().Get("Cache-Control") != "no-cache" || !strings.Contains(w.Body.String(), `gtag('config',"G-ABC123")`) {
		t.Fatalf("consented tracking response = %d, headers %#v, body %q", w.Code, w.Header(), w.Body.String())
	}
	for _, host := range []string{"caslinkexample.onion", "caslinkexample.i2p"} {
		overlayRequest := httptest.NewRequest(http.MethodGet, "/server/tracking.js", nil)
		overlayRequest.Host = host
		overlayRequest.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(encoded))})
		if data := newPageData(h.cfg, overlayRequest, "Home", nil); data.TrackingTags != "" || data.TrackingNoscript != "" {
			t.Fatalf("tracking markup rendered on overlay host %q: tags=%q noscript=%q", host, data.TrackingTags, data.TrackingNoscript)
		}
		overlay := httptest.NewRecorder()
		h.TrackingJS(overlay, overlayRequest)
		if overlay.Code != http.StatusNotFound {
			t.Fatalf("overlay tracking status for %s = %d, want 404", host, overlay.Code)
		}
	}
}

func TestMaintenanceDashboardLocalizesMessage(t *testing.T) {
	h := newPagesTestHandler(t)
	r := httptest.NewRequest(http.MethodGet, "/maintenance", nil)
	r.Header.Set("Accept-Language", "fr")
	w := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.MaintenanceDashboard)).ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("maintenance dashboard status = %d, want 503", w.Code)
	}
	for _, want := range []string{"Service indisponible", "La base de données n’a pas pu être ouverte", `lang="fr"`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("localized maintenance dashboard missing %q", want)
		}
	}
	if strings.Contains(w.Body.String(), "The database could not be opened") {
		t.Fatal("maintenance dashboard exposed English fallback copy for French")
	}
	assertMaintenanceAdminShell(t, w.Body.String())
}

func TestMaintenanceDashboardShowsLocalizedPublicSafeDiagnostics(t *testing.T) {
	h := newPagesTestHandler(t)
	r := httptest.NewRequest(http.MethodGet, "/maintenance", nil)
	r.Header.Set("Accept-Language", "fr")
	w := httptest.NewRecorder()
	info := MaintenanceInfo{
		Reason: "database_connection",
		Since:  time.Date(2026, 12, 15, 10, 30, 0, 0, time.UTC),
		SelfHealing: MaintenanceSelfHealingInfo{
			Exhausted: true,
			Attempts:  3,
		},
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.MaintenanceDashboardWithInfo(w, r, info, true)
	})
	i18n.LanguageMiddleware(handler).ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("maintenance dashboard status = %d, want 503", w.Code)
	}
	for _, want := range []string{
		"Diagnostics de maintenance", "Échec de la connexion à la base de données",
		"La récupération automatique est arrêtée", "Tentatives échouées", "épuisement de la récupération automatique",
	} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("localized maintenance dashboard missing %q", want)
		}
	}
	for _, forbidden := range []string{"/etc/", "password=", "host=", "database_url"} {
		if strings.Contains(w.Body.String(), forbidden) {
			t.Errorf("maintenance dashboard exposed %q", forbidden)
		}
	}
	assertMaintenanceAdminShell(t, w.Body.String())
}

func assertMaintenanceAdminShell(t *testing.T, body string) {
	t.Helper()
	for _, want := range []string{`class="topbar"`, `class="badge badge-warning"`, `id="main-content" class="site-main"`, `class="admin-footer"`, `href="#main-content"`} {
		if !strings.Contains(body, want) {
			t.Errorf("maintenance admin shell missing %q", want)
		}
	}
	for _, forbidden := range []string{`id="admin-navigation"`, `name="csrf_token"`, `/server/auth/logout`, `id="cookie-consent"`, `class="toast"`, `<script`} {
		if strings.Contains(body, forbidden) {
			t.Errorf("maintenance admin shell contains %q", forbidden)
		}
	}
	if strings.Count(body, `class="page-title"`) != 1 || strings.Count(body, `class="skip-link"`) != 1 {
		t.Errorf("maintenance shell should have exactly one page title and one skip link")
	}
}

func TestHealthPageLocalizesHumanReadableValues(t *testing.T) {
	h := newPagesTestHandler(t)
	health := HealthResponse{
		Project: ProjectInfo{Name: "Caslink", Tagline: "Slogan de l’application", Description: "Description de l’application"},
		Status:  "degraded", Version: "1.0.0", Mode: "development",
		Uptime:      "2d 5h 30m",
		Features:    FeaturesInfo{Tor: TorInfo{Status: "disabled"}, I2P: I2PInfo{Status: "unavailable"}},
		Checks:      ChecksInfo{Database: "ok", Cache: "error", Disk: "ok", Scheduler: "ok"},
		Maintenance: &MaintenanceInfo{Reason: "database_connection", Message: "Database connection failed"},
	}
	r := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	r.Header.Set("Accept-Language", "fr")
	w := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.HealthStatus(w, r, health, http.StatusServiceUnavailable)
	})).ServeHTTP(w, r)
	for _, want := range []string{"Slogan de l’application", "Description de l’application", "Désactivé", "Indisponible", "Développement", "Échec de la connexion à la base de données", "2 jours 5 heures"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("localized health page missing %q", want)
		}
	}
	visibleText := html.UnescapeString(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(w.Body.String(), " "))
	for _, untranslated := range []string{"Self-hosted URL shortener", "A secure, mobile-first", "Database connection failed", "disabled", "unavailable"} {
		if strings.Contains(visibleText, untranslated) {
			t.Errorf("health page exposed untranslated value %q", untranslated)
		}
	}
}

func TestHealthPageRendersLocalizedDynamicCheckRows(t *testing.T) {
	h := newPagesTestHandler(t)
	health := HealthResponse{
		Project: ProjectInfo{Name: "Caslink"}, Status: "degraded", Version: "1.0.0",
		GoVersion: "go1.25.0", Uptime: "2d 5h 30m", Mode: "production",
		Build:   BuildInfo{Commit: "abc1234", Date: "2026-01-10T10:00:00Z"},
		Cluster: ClusterInfo{Enabled: true, Status: "connected", Primary: "https://node1.example.test", Nodes: []string{"https://node1.example.test", "https://node2.example.test"}, Role: "member"},
		Checks: ChecksInfo{
			Database: "ok", Cache: "degraded", Disk: "error", Scheduler: "ok", Tor: "ok", I2P: "ok",
			GeoIP:        map[string]string{"geoip_country": "ok"},
			Blocklists:   map[string]string{"blocklist_ads": "ok"},
			SecurityData: map[string]string{"data_countries": "ok", "cve_nvd": "degraded", "trivy_db": "error"},
			Replicas:     map[string]string{"replica_eu": "degraded", "replication_publisher": "ok"},
			Order:        []string{"geoip_country", "data_countries", "cve_nvd", "trivy_db", "blocklist_ads", "replica_eu", "replication_publisher"},
		},
		Stats:     StatsInfo{RequestsTotal: 7, Requests24h: 3, ActiveConnections: 2},
		Timestamp: time.Date(2026, 12, 15, 10, 30, 0, 0, time.UTC),
	}
	r := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	r.Header.Set("Accept-Language", "en")
	w := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.HealthStatus(w, r, health, http.StatusServiceUnavailable)
	})).ServeHTTP(w, r)
	body := w.Body.String()
	for _, want := range []string{
		"🗄️ Database", "💾 Cache", "💿 Disk", "⏰ Scheduler", "🌍 GeoIP country",
		"🛡️ Blocklist: ads", "📄 Data: countries", "🛡️ CVE data", "🛡️ Trivy: db", "📡 Replica: eu", "📡 Replication: publisher",
		`<h1 class="page-title">📦 Caslink</h1>`, `<code>go1.25.0</code>`, `<code>abc1234</code>`,
		`datetime="2026-01-10T10:00:00Z"`, `class="badge badge-production">Production</span>`,
		`class="node-list"`, `class="node-item"`, `class="code-content">https://node1.example.test`, `data-copy="https://node1.example.test"`, `badge badge-info">👑 Primary`, `class="feature-list"`,
		`class="status-icon" aria-hidden="true"`,
		"2 days 5 hours", "January 10, 2026 at 10:00:00 UTC",
		`class="status status-ok">✅ OK`, `class="status status-warning">⚠️ Degraded`,
		`class="status status-error">❌ Error`, `class="info-list stats-grid"`,
		"📥 Total Requests", "📅 Requests (24 hours)", "🔌 Active Connections",
		`class="auto-refresh"`, `id="countdown">30</span>s`, `http-equiv="refresh" content="30"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("health page missing %q", want)
		}
	}
	for _, forbidden := range []string{"health.check.unknown", "blocklist_ads", "geoip_country", "cve_nvd", "trivy_db", "replica_eu", "replication_publisher"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("health page exposed untranslated check key %q", forbidden)
		}
	}
	checkTable := body[strings.Index(body, `id="health-checks"`):]
	for before, after := range map[string]string{
		`<h1 class="page-title">`: `class="status-banner`,
		`class="status-banner`:    `id="health-version"`,
		`id="health-version"`:     `id="health-runtime"`,
		`id="health-runtime"`:     `id="health-cluster"`,
		`id="health-cluster"`:     `id="health-features"`,
		`id="health-features"`:    `id="health-checks"`,
		`id="health-checks"`:      `id="health-stats"`,
	} {
		beforeIndex := strings.Index(body, before)
		if !strings.Contains(body, before) || strings.Index(body, after) <= beforeIndex {
			t.Errorf("health page order is invalid: %q must precede %q", before, after)
		}
	}
	orderedCheckLabels := []string{
		"⏰ Scheduler", "🧅 Tor", "🌐 I2P", "🌍 GeoIP country", "📄 Data: countries",
		"🛡️ CVE data", "🛡️ Trivy: db", "🛡️ Blocklist: ads", "📡 Replica: eu", "📡 Replication: publisher",
	}
	previous := -1
	for _, label := range orderedCheckLabels {
		index := strings.Index(checkTable, label)
		if index <= previous {
			t.Errorf("health check order is invalid at %q", label)
		}
		previous = index
	}
}

func TestHealthCheckLabelsAreLocalizedWithIconsForEveryLanguage(t *testing.T) {
	checks := ChecksInfo{
		Database: "ok", Cache: "ok", Disk: "ok", Scheduler: "ok", Config: "ok", Cluster: "ok", Tor: "ok", I2P: "ok",
		GeoIP:        map[string]string{"geoip_city_ipv4": "ok"},
		Blocklists:   map[string]string{"blocklist_operator_list": "ok"},
		SecurityData: map[string]string{"data_operator_file": "ok", "cve_nvd": "ok", "trivy_db": "ok"},
		Replicas:     map[string]string{"replica_primary": "ok", "replication_publisher": "ok"},
	}
	emojis := map[string]string{
		"database": "🗄️", "cache": "💾", "disk": "💿", "scheduler": "⏰", "config": "⚙️", "cluster": "🔗", "tor": "🧅", "i2p": "🌐",
		"geoip_city_ipv4": "🌍", "blocklist_operator_list": "🛡️", "data_operator_file": "📄", "cve_nvd": "🛡️", "trivy_db": "🛡️", "replica_primary": "📡", "replication_publisher": "📡",
	}
	for _, lang := range i18n.SupportedLanguages() {
		for _, row := range healthCheckPageRows(lang, checks) {
			if row.Label == i18n.Tf(lang, "health.check.unknown", "key", row.Key) {
				t.Errorf("%s check %q fell back to health.check.unknown", lang, row.Key)
			}
			if emoji := emojis[row.Key]; emoji != "" && !strings.Contains(row.Label, emoji) {
				t.Errorf("%s check %q label %q omitted emoji %q", lang, row.Key, row.Label, emoji)
			}
			if row.StatusClass == "" || row.StatusIcon == "" || row.Value == "" {
				t.Errorf("%s check %q omitted status presentation: %+v", lang, row.Key, row)
			}
		}
	}
}

func TestOnionLocationAdvertisementGate(t *testing.T) {
	if got := buildOnionLocation(true, true, false, "caslinkexample.onion", "/app/server/about?lang=en"); got != "http://caslinkexample.onion/app/server/about?lang=en" {
		t.Fatalf("Onion-Location meta URL = %q", got)
	}
	for _, test := range []struct {
		name, address, path       string
		exposed, running, overlay bool
	}{
		{name: "not exposed", address: "caslinkexample.onion", path: "/", running: true},
		{name: "not running", address: "caslinkexample.onion", path: "/", exposed: true},
		{name: "overlay request", address: "caslinkexample.onion", path: "/", exposed: true, running: true, overlay: true},
		{name: "invalid address", address: "clearnet.example", path: "/", exposed: true, running: true},
		{name: "invalid path", address: "caslinkexample.onion", path: "//evil.example", exposed: true, running: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := buildOnionLocation(test.exposed, test.running, test.overlay, test.address, test.path); got != "" {
				t.Fatalf("Onion-Location must be omitted, got %q", got)
			}
		})
	}
}

func TestPageDataAdvertisesOnionOnlyForClearnetPages(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Tor.Expose = true
	cfg.Server.BaseURL = "/app"
	r := httptest.NewRequest(http.MethodGet, "http://example.com/server/about?lang=en", nil)
	r = r.WithContext(config.WithOnionAdvertisement(r.Context(), "caslinkexample.onion"))
	data := newPageData(cfg, r, "About", nil)
	if data.OnionLocation != "http://caslinkexample.onion/app/server/about?lang=en" {
		t.Fatalf("clearnet page Onion-Location = %q", data.OnionLocation)
	}
	onion := httptest.NewRequest(http.MethodGet, "http://caslinkexample.onion/server/about", nil)
	onion = onion.WithContext(config.WithOverlayHost(onion.Context(), "caslinkexample.onion"))
	onion = onion.WithContext(config.WithOnionAdvertisement(onion.Context(), "caslinkexample.onion"))
	if got := newPageData(cfg, onion, "About", nil).OnionLocation; got != "" {
		t.Fatalf("overlay page must not advertise Onion-Location, got %q", got)
	}
}

// newPagesTestHandler builds a PagesHandler with a real renderer and a nil
// Tor manager getter (disabling all Tor sections), mirroring the other
// handler tests' convention of using real dependencies over mocks.
func newPagesTestHandler(t *testing.T) *PagesHandler {
	t.Helper()

	cfg := config.DefaultConfig()
	renderer, err := tmpl.New()
	if err != nil {
		t.Fatalf("tmpl.New failed: %v", err)
	}

	return NewPagesHandler(cfg, renderer, "1.2.3", "2026-01-01", "https://caslink.casapps.us", nil)
}

// ---- About ----

func TestHomeRendersPublicURLShortenerLandingPage(t *testing.T) {
	h := newPagesTestHandler(t)
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	w := httptest.NewRecorder()
	h.Home(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("home status = %d, want %d: %s", w.Code, http.StatusOK, w.Body.String())
	}
	for _, content := range []string{i18n.T("en", "about.tagline"), i18n.T("en", "pages.destination_url"), i18n.T("en", "pages.custom_code_optional"), i18n.T("en", "pages.shorten"), `class="page-header page-header--hero text-center stack"`, `class="url-shortener-form"`, `name="csrf_token"`} {
		if !strings.Contains(w.Body.String(), content) {
			t.Errorf("home page is missing %q", content)
		}
	}
	mainStart := strings.Index(w.Body.String(), `<main id="main-content"`)
	if mainStart < 0 {
		t.Fatal("homepage is missing its main landmark")
	}
	mainEnd := strings.Index(w.Body.String()[mainStart:], `</main>`)
	if mainEnd < 0 {
		t.Fatal("homepage main landmark is not closed")
	}
	main := w.Body.String()[mainStart : mainStart+mainEnd]
	if strings.Contains(main, `class="section-card"`) || strings.Contains(main, "<h2") {
		t.Fatal("the homepage must render the shortening tool directly without a card or extra heading")
	}
	if got := strings.Count(w.Body.String(), "<h1"); got != 1 {
		t.Fatalf("homepage h1 count = %d, want 1", got)
	}

	r = httptest.NewRequest(http.MethodGet, "/", nil)
	r = r.WithContext(context.WithValue(r.Context(), UserContextKey, &service.User{Username: "visitor"}))
	w = httptest.NewRecorder()
	h.Home(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `action="/urls"`) || !strings.Contains(w.Body.String(), i18n.T("en", "pages.destination_url")) {
		t.Fatalf("signed-in home status/body does not include link form: %d %s", w.Code, w.Body.String())
	}

	r = httptest.NewRequest(http.MethodGet, "/?created=abc_123", nil)
	w = httptest.NewRecorder()
	h.Home(w, r)
	if !strings.Contains(w.Body.String(), `href="/abc_123"`) || !strings.Contains(w.Body.String(), `data-js-copy`) || !strings.Contains(w.Body.String(), `data-copy="/abc_123"`) || !strings.Contains(w.Body.String(), i18n.T("en", "pages.short_url")) {
		t.Fatalf("homepage does not render a completed shortening result: %s", w.Body.String())
	}
	r = httptest.NewRequest(http.MethodGet, "/?created=%3Cscript%3E", nil)
	w = httptest.NewRecorder()
	h.Home(w, r)
	if strings.Contains(w.Body.String(), "<script>") {
		t.Fatal("homepage rendered an invalid short code from the query string")
	}

	h.cfg.Caslink.URL.AllowAnonymousCreation = false
	r = httptest.NewRequest(http.MethodGet, "/", nil)
	w = httptest.NewRecorder()
	h.Home(w, r)
	if strings.Contains(w.Body.String(), `class="url-shortener-form"`) || !strings.Contains(w.Body.String(), i18n.T("en", "auth.login")) {
		t.Fatalf("disabled guest creation should show sign-in actions: %s", w.Body.String())
	}
}

func TestAboutRenders(t *testing.T) {
	h := newPagesTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	w := httptest.NewRecorder()
	h.About(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), i18n.T("en", "about.tagline")) {
		t.Error("expected the tagline to appear in the About page")
	}
	if !strings.Contains(w.Body.String(), `<a href="https://db-ip.com/">IP Geolocation by DB-IP</a>`) {
		t.Error("expected the required DB-IP attribution to appear on the About page")
	}
	if strings.Contains(w.Body.String(), `href="/server/contact"`) {
		t.Error("the About page must link to the security page instead of the contact form")
	}
}

func TestSecurityPagePublishesPGPLinkWhenKeypairExists(t *testing.T) {
	h := newPagesTestHandler(t)
	response := httptest.NewRecorder()
	h.Security(response, httptest.NewRequest(http.MethodGet, "/server/security", nil))
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), `href="/.well-known/pgp-key.asc"`) {
		t.Fatalf("security page without a keypair status=%d body=%s", response.Code, response.Body.String())
	}

	manager, err := securitykey.NewManager(t.TempDir(), []byte("security-page-test-secret-32-bytes-long"), nil)
	if err != nil {
		t.Fatalf("create PGP manager: %v", err)
	}
	if _, err := manager.Generate(t.Context(), "caslink security page test"); err != nil {
		t.Fatalf("generate PGP key: %v", err)
	}
	h.SetPGPManager(manager)
	response = httptest.NewRecorder()
	h.Security(response, httptest.NewRequest(http.MethodGet, "/server/security", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `href="/.well-known/pgp-key.asc"`) {
		t.Fatalf("security page with a keypair status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAPISecurityUsesKeyPresenceAndNullsUnresolvableURLs(t *testing.T) {
	t.Setenv("DOMAIN", "")
	h := newPagesTestHandler(t)
	manager, err := securitykey.NewManager(t.TempDir(), []byte("security-api-test-secret-32-bytes-long"), nil)
	if err != nil {
		t.Fatalf("create PGP manager: %v", err)
	}
	if _, err := manager.Generate(t.Context(), "caslink security api test"); err != nil {
		t.Fatalf("generate PGP key: %v", err)
	}
	h.SetPGPManager(manager)

	request := httptest.NewRequest(http.MethodGet, "https://caslink.com/api/v1/server/security", nil)
	h.cfg.Server.Domains = []string{"caslink.com"}
	response := httptest.NewRecorder()
	h.APISecurity(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("security API status=%d body=%s", response.Code, response.Body.String())
	}
	var payload struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode security API: %v", err)
	}
	pgp, ok := payload.Data["pgp"].(map[string]any)
	if !ok || pgp["available"] != true || pgp["url"] != "https://caslink.com/.well-known/pgp-key.asc" {
		t.Fatalf("PGP response did not follow key availability: %#v", payload.Data["pgp"])
	}
	if pgp["fingerprint"] == nil || pgp["fingerprint"] == "" {
		t.Fatalf("PGP response omitted fingerprint: %#v", pgp)
	}

	h.cfg.Server.Domains = nil
	h.cfg.Server.Mode = "production"
	t.Setenv("HOSTNAME", "invalid")
	noOriginRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/security", nil)
	noOriginRequest.Host = ""
	noOriginRequest.URL.Host = ""
	base := h.requestBaseURL(noOriginRequest)
	response = httptest.NewRecorder()
	h.APISecurity(response, noOriginRequest)
	if response.Code != http.StatusOK {
		t.Fatalf("no-origin security API status=%d body=%s", response.Code, response.Body.String())
	}
	payload.Data = nil
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode no-origin security API: %v", err)
	}
	pgp, ok = payload.Data["pgp"].(map[string]any)
	wantPGPURL := any(nil)
	if base != "" {
		wantPGPURL = base + "/.well-known/pgp-key.asc"
	}
	if !ok || pgp["available"] != true || pgp["url"] != wantPGPURL || pgp["fingerprint"] == nil {
		t.Fatalf("no-origin PGP response = %#v", payload.Data["pgp"])
	}
	for _, key := range []string{"policy_url", "thanks_url", "report_url"} {
		value, exists := payload.Data[key]
		if !exists {
			t.Errorf("security API omitted %s", key)
		} else if base == "" && value != nil {
			t.Errorf("security API %s = %#v, want an explicit null when no origin resolves", key, value)
		} else if base != "" {
			resolvedURL, ok := value.(string)
			if !ok || !strings.HasPrefix(resolvedURL, base+"/") {
				t.Errorf("security API %s = %#v, want a URL under %q", key, value, base)
			}
		}
	}
	for _, contact := range payload.Data["contacts"].([]any) {
		entry := contact.(map[string]any)
		if base == "" && entry["type"] == "contact_form" {
			t.Fatal("no-origin response exposed a contact form URL")
		}
	}
	h.cfg.Server.Pages.Contact.Enabled = false
	response = httptest.NewRecorder()
	h.APISecurity(response, noOriginRequest)
	payload.Data = nil
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode disabled-contact security API: %v", err)
	}
	if _, exists := payload.Data["report_url"]; exists {
		t.Fatal("security API exposed report_url while contact page is disabled")
	}
}

func TestAboutRendersSanitizedLocalizedOperatorContent(t *testing.T) {
	h := newPagesTestHandler(t)
	h.cfg.Server.Branding.Content.About = config.OperatorContentConfig{
		Format: "md",
		Body:   map[string]any{"default": "# Operator note\n\n[Contact](/server/contact) <script>alert(1)</script> {project_name}"},
	}
	r := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	w := httptest.NewRecorder()
	h.About(w, r)
	body := w.Body.String()
	operatorContent := body
	if start := strings.Index(body, `<section class="section-card operator-content"`); start >= 0 {
		operatorContent = body[start:]
		if end := strings.Index(operatorContent, `</section>`); end >= 0 {
			operatorContent = operatorContent[:end]
		}
	}
	if !strings.Contains(body, "<h3>Operator note</h3>") {
		t.Error("expected operator Markdown h1 to render as h3")
	}
	if strings.Contains(operatorContent, "<script") || strings.Contains(operatorContent, `href="/server/contact"`) {
		t.Error("operator content must strip scripts and contact-form links")
	}
	if !strings.Contains(body, "caslink") {
		t.Error("expected project_name placeholder to be substituted")
	}
}

func TestTermsOperatorContentOverridesBuiltIn(t *testing.T) {
	h := newPagesTestHandler(t)
	h.cfg.Server.Branding.Content.Terms = config.OperatorContentConfig{Format: "html", Body: "<h1>Operator terms</h1><p>Applies here.</p>"}
	r := httptest.NewRequest(http.MethodGet, "/server/terms", nil)
	w := httptest.NewRecorder()
	h.Terms(w, r)
	if !strings.Contains(w.Body.String(), "<h3>Operator terms</h3>") {
		t.Error("expected sanitized operator terms")
	}
	if strings.Contains(w.Body.String(), "terms.acceptance_default") || strings.Contains(w.Body.String(), "By using") {
		t.Error("built-in terms should be replaced when an operator entry is usable")
	}
}

func TestOperatorHeaderAndFooterUseStrictSanitization(t *testing.T) {
	h := newPagesTestHandler(t)
	h.cfg.Server.Branding.Content.Header = config.OperatorContentConfig{Format: "html", Body: `<p>Header note</p><script>bad()</script>`}
	h.cfg.Server.Branding.Content.Footer = config.OperatorContentConfig{Format: "html", Body: `<p>Footer note</p><table><tr><td>blocked</td></tr></table><h1>Heading</h1>`}
	response := httptest.NewRecorder()
	h.About(response, httptest.NewRequest(http.MethodGet, "/server/about", nil))
	body := response.Body.String()
	headerStart := strings.Index(body, `<header class="site-header">`)
	if headerStart < 0 {
		t.Fatalf("public header missing: %s", body)
	}
	header := body[headerStart:]
	if end := strings.Index(header, "</header>"); end >= 0 {
		header = header[:end]
	}
	if !strings.Contains(header, "<p>Header note</p>") || strings.Contains(header, "<script") {
		t.Fatalf("header content was not sanitized/rendered: %s", header)
	}
	footerElement := strings.Index(body, `<footer class="site-footer">`)
	footerStart := -1
	if footerElement >= 0 {
		footerStart = strings.Index(body[footerElement:], "<div")
		if footerStart >= 0 {
			footerStart += footerElement
		}
	}
	if footerStart < 0 {
		t.Fatalf("footer branding block missing: %s", body)
	}
	footer := body[footerStart:]
	if end := strings.Index(footer, "</div>"); end >= 0 {
		footer = footer[:end]
	}
	if !strings.Contains(footer, "<p>Footer note</p>") || strings.Contains(footer, "<table") || strings.Contains(footer, "<td") || !strings.Contains(footer, "<h3>Heading</h3>") {
		t.Fatalf("footer content did not follow the strict policy and heading shift: %s", footer)
	}
}

func TestSharedPageDataUsesOperatorContentRenderer(t *testing.T) {
	h := newPagesTestHandler(t)
	h.cfg.Server.Branding.Content.Header = config.OperatorContentConfig{Format: "html", Body: `<p>Shared header</p><script>bad()</script>`}
	data := newPageData(h.cfg, httptest.NewRequest(http.MethodGet, "/users/profile", nil), "Profile", nil)
	if data.OperatorContent == nil {
		t.Fatal("shared page data did not receive the operator renderer")
	}
	rendered := string(data.OperatorContent("header"))
	if !strings.Contains(rendered, "Shared header") || strings.Contains(rendered, "<script") {
		t.Fatalf("shared operator content was not rendered safely: %q", rendered)
	}
}

// ---- Help ----

func TestHelpRendersWithNilTorManager(t *testing.T) {
	h := newPagesTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "https://example.test/server/help", nil)
	w := httptest.NewRecorder()
	h.Help(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	for _, want := range []string{"Getting Started", `class="hub-list"`, `href="/server/help/mcp"`, i18n.T("en", "help.mcp.page_intro")} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("Help page is missing %q", want)
		}
	}
	if strings.Contains(w.Body.String(), `href="/server/contact"`) {
		t.Error("the Help page must link to the security page instead of the contact form")
	}
}

func TestHelpUsesHTTPSWhenSSLEnabled(t *testing.T) {
	h := newPagesTestHandler(t)
	h.cfg.Server.SSL.Enabled = true
	h.cfg.Server.Domains = []string{"caslink.casapps.us"}

	r := httptest.NewRequest(http.MethodGet, "https://caslink.casapps.us/server/help", nil)
	w := httptest.NewRecorder()
	h.Help(w, r)

	if !strings.Contains(w.Body.String(), "https://caslink.casapps.us") {
		t.Error("expected the API base to use https:// when SSL is enabled")
	}
}

func TestHelpUsesHTTPWhenSSLDisabled(t *testing.T) {
	h := newPagesTestHandler(t)
	h.cfg.Server.SSL.Enabled = false
	h.cfg.Server.Domains = []string{"caslink.casapps.us"}

	r := httptest.NewRequest(http.MethodGet, "http://caslink.casapps.us/server/help", nil)
	w := httptest.NewRecorder()
	h.Help(w, r)

	if !strings.Contains(w.Body.String(), "http://caslink.casapps.us") {
		t.Error("expected the API base to use http:// when SSL is disabled")
	}
}

func TestHelpFallsBackToDefaultFQDN(t *testing.T) {
	h := newPagesTestHandler(t)
	h.cfg.Server.FQDN = ""

	r := httptest.NewRequest(http.MethodGet, "/server/help", nil)
	w := httptest.NewRecorder()
	h.Help(w, r)

	if strings.Contains(w.Body.String(), "caslink.casapps.us") {
		t.Error("help must not invent a default FQDN when none is configured or resolved")
	}
}

func TestRequestHostMatchesOverlayAddressWithOptionalPort(t *testing.T) {
	for _, host := range []string{"caslinkexample.onion", "caslinkexample.onion:8080"} {
		if !requestHostMatches(httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil), "caslinkexample.onion") {
			t.Errorf("expected active overlay host %q to match", host)
		}
	}
	if requestHostMatches(httptest.NewRequest(http.MethodGet, "http://other.example.test/", nil), "caslinkexample.onion") {
		t.Error("clearnet host must not match the active overlay address")
	}
}

func TestPrivacyServicesIncludeConfiguredAnalyticsProvider(t *testing.T) {
	privacy := config.DefaultConfig().Server.Privacy
	privacy.Data.Sharing = []config.PrivacySharing{{Condition: "analytics", When: "with consent", Data: "Page views and browser type"}}
	services := privacyServicesWithTracking(privacy, config.TrackingConfig{Type: "matomo"})
	if len(services) != len(privacy.ThirdParty.Services)+1 {
		t.Fatalf("services=%+v", services)
	}
	service := services[len(services)-1]
	if service.Name != "Matomo" || service.Purpose != "Usage analytics" || service.DataSent != "Page views and browser type" {
		t.Fatalf("auto-populated analytics service=%+v", service)
	}
	if duplicate := privacyServicesWithTracking(config.PrivacyConfig{ThirdParty: config.PrivacyThirdParty{Services: services}}, config.TrackingConfig{Type: "matomo"}); len(duplicate) != len(services) {
		t.Fatalf("configured service was duplicated: %+v", duplicate)
	}
}

func TestBuiltInPrivacyContentUsesAIDataCollectionPolicy(t *testing.T) {
	collection, _, _ := builtInPrivacyContent("en", false)
	if !strings.Contains(collection, "Payment information (unless explicitly required by the service)") {
		t.Fatalf("built-in privacy collection text does not match the project policy: %s", collection)
	}
}

func TestCCPAOptOutDowngradesConsentAndGPCPreventsOptIn(t *testing.T) {
	h := newPagesTestHandler(t)
	h.cfg.Server.Privacy.Data.Sold = true
	request := httptest.NewRequest(http.MethodPost, "/server/ccpa", strings.NewReader("choice=opt-out"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	h.CCPA(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("opt-out status=%d", response.Code)
	}
	var optOut, consent *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "ccpa_opt_out" {
			optOut = cookie
		}
		if cookie.Name == "cookie_consent" {
			consent = cookie
		}
	}
	if optOut == nil || optOut.Value != "true" || optOut.MaxAge != 31536000 {
		t.Fatalf("opt-out cookie=%+v", optOut)
	}
	if consent == nil {
		t.Fatal("opt-out must downgrade consent to essential-only")
	}
	decoded, err := url.QueryUnescape(consent.Value)
	if err != nil {
		t.Fatalf("decode consent cookie: %v", err)
	}
	var state consentState
	if err := json.Unmarshal([]byte(decoded), &state); err != nil {
		t.Fatalf("decode consent state: %v", err)
	}
	if !state.Essential || state.Preferences || state.Analytics {
		t.Fatalf("opt-out consent=%+v", state)
	}
	blockedOptIn := httptest.NewRequest(http.MethodPost, "/server/ccpa", strings.NewReader("choice=opt-in"))
	blockedOptIn.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	blockedOptIn.Header.Set("Sec-GPC", "1")
	blockedOptIn = blockedOptIn.WithContext(requestprivacy.WithSignals(blockedOptIn.Context(), requestprivacy.Signals{GPCOptOut: true}))
	blockedResponse := httptest.NewRecorder()
	h.CCPA(blockedResponse, blockedOptIn)
	if cookies := blockedResponse.Result().Cookies(); len(cookies) == 0 || cookies[0].Name != "ccpa_opt_out" || cookies[0].Value != "true" {
		t.Fatalf("GPC must prevent opt-in: cookies=%+v", cookies)
	}
}

func TestDNTOptOutDisablesNonessentialConsentWithoutCCPAOptOut(t *testing.T) {
	h := newPagesTestHandler(t)
	h.cfg.Server.Privacy.Data.Sold = true
	r := httptest.NewRequest(http.MethodPost, "/server/consent", strings.NewReader("choice=accept"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(requestprivacy.WithSignals(r.Context(), requestprivacy.Signals{DNTOptOut: true}))
	w := httptest.NewRecorder()
	h.Consent(w, r)
	var consent *http.Cookie
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == "cookie_consent" {
			consent = cookie
		}
		if cookie.Name == "ccpa_opt_out" {
			t.Fatal("DNT must not set the CCPA opt-out cookie")
		}
	}
	if consent == nil {
		t.Fatal("consent state should remain persisted as essential-only")
	}
	decoded, err := url.QueryUnescape(consent.Value)
	if err != nil {
		t.Fatalf("decode consent cookie: %v", err)
	}
	var state consentState
	if err := json.Unmarshal([]byte(decoded), &state); err != nil {
		t.Fatalf("decode consent state: %v", err)
	}
	if state.Preferences || state.Analytics {
		t.Fatalf("DNT consent must be essential-only: %+v", state)
	}
}

func TestHelpUsesConfiguredMarkdownAndSanitizesRawHTML(t *testing.T) {
	h := newPagesTestHandler(t)
	h.cfg.Server.Pages.Help.Content = "# Operator help\n\n## Nested topic\n\nUse [the API](https://example.test/api) and <script>alert(1)</script>.\n\n- First\n- Second"
	w := httptest.NewRecorder()
	h.Help(w, httptest.NewRequest(http.MethodGet, "/server/help", nil))
	body := w.Body.String()
	helpContent := body
	if start := strings.Index(body, `<section class="section-card help-content"`); start >= 0 {
		helpContent = body[start:]
		if end := strings.Index(helpContent, `</section>`); end >= 0 {
			helpContent = helpContent[:end]
		}
	}
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(helpContent, "<h3>Operator help</h3>") || !strings.Contains(helpContent, "<h4>Nested topic</h4>") || !strings.Contains(helpContent, "<ul>") || !strings.Contains(helpContent, "<li>First</li>") || !strings.Contains(helpContent, "<li>Second</li>") {
		t.Fatalf("configured Markdown was not rendered: %s", body)
	}
	if strings.Contains(helpContent, "<script") {
		t.Fatal("raw HTML in configured help must be sanitized")
	}
}

// ---- buildHelpSections ----

func TestBuildHelpSectionsIncludesAPIBase(t *testing.T) {
	sections := buildHelpSections("https://example.test", "/api/v1")
	if len(sections) == 0 {
		t.Fatal("expected at least one help section")
	}
	found := false
	for _, s := range sections {
		for _, item := range s.Items {
			if strings.Contains(item.Content, "https://example.test") {
				found = true
			}
		}
	}
	if !found {
		t.Error("expected the API base to appear in at least one help item")
	}
}

// ---- Privacy ----

func TestPrivacyRenders(t *testing.T) {
	h := newPagesTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/server/privacy", nil)
	w := httptest.NewRecorder()
	h.Privacy(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	buildDate, err := time.Parse("2006-01-02", "2026-01-01")
	if err != nil {
		t.Fatal(err)
	}
	updated := requestTimestamp(r, buildDate)
	for _, expected := range []string{"Data we collect", "How we use your data", "Data security", "Data storage and third parties", "Data retention", "Your rights", "Third-party services", "Manage cookie preferences", "currently served without TLS", updated, i18n.T("en", "security.title"), "<strong>We collect only what is necessary", "<li>Email address (for account recovery and notifications)</li>"} {
		if !strings.Contains(w.Body.String(), expected) {
			t.Errorf("privacy page missing required content %q", expected)
		}
	}
}

func TestPrivacyRendersConditionalCCPANotice(t *testing.T) {
	h := newPagesTestHandler(t)

	request := httptest.NewRequest(http.MethodGet, "/server/privacy", nil)
	response := httptest.NewRecorder()
	h.Privacy(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("privacy page status with data sales disabled = %d", response.Code)
	}
	if !strings.Contains(response.Body.String(), `id="ccpa-notice"`) || !strings.Contains(response.Body.String(), i18n.T("en", "privacy.never_sell")) {
		t.Fatal("privacy page must show the localized CCPA no-sale notice when data sales are disabled")
	}
	if strings.Contains(response.Body.String(), `id="ccpa-opt-out"`) || strings.Contains(response.Body.String(), `action="/server/ccpa"`) {
		t.Fatal("privacy page must not show the CCPA opt-out control when data sales are disabled")
	}

	h.cfg.Server.Privacy.Data.Sold = true
	request = httptest.NewRequest(http.MethodGet, "/server/privacy", nil)
	response = httptest.NewRecorder()
	h.Privacy(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("privacy page status with data sales enabled = %d", response.Code)
	}
	if !strings.Contains(response.Body.String(), `id="ccpa-opt-out"`) || !strings.Contains(response.Body.String(), `action="/server/ccpa"`) {
		t.Fatal("privacy page must show the opt-out form when data sales are enabled")
	}
	if strings.Contains(response.Body.String(), `id="ccpa-notice"`) {
		t.Fatal("privacy page must not show the no-sale notice when data sales are enabled")
	}
}

func TestPrivacyBuiltInTextUsesSelectedLanguage(t *testing.T) {
	h := newPagesTestHandler(t)
	request := httptest.NewRequest(http.MethodGet, "/server/privacy?lang=es", nil)
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.Privacy)).ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("Spanish privacy page status = %d", response.Code)
	}
	for _, expected := range []string{"Recopilamos solo lo necesario", "Información de la cuenta", "Cómo protegemos sus datos", "Este sitio se sirve actualmente sin TLS."} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("Spanish privacy page is missing translated built-in content %q", expected)
		}
	}
	if strings.Contains(response.Body.String(), "We collect only what is necessary") {
		t.Fatal("Spanish privacy page contains English built-in policy text")
	}
}

func TestPrivacyPageReflectsStorageAndTrackingConfiguration(t *testing.T) {
	h := newPagesTestHandler(t)
	h.cfg.Server.Privacy.Data.StoredOnServer = false
	h.cfg.Server.Tracking.Type = "matomo"
	h.cfg.Server.Privacy.Cookies.Analytics.Enabled = true

	r := httptest.NewRequest(http.MethodGet, "/server/privacy", nil)
	w := httptest.NewRecorder()
	h.Privacy(w, r)
	body := w.Body.String()
	if !strings.Contains(body, i18n.T("en", "privacy.external_storage")) {
		t.Error("privacy page should describe externally stored data when stored_on_server is false")
	}
	if strings.Contains(body, i18n.T("en", "privacy.data_stored")) {
		t.Error("privacy summary must not claim data stays on this server when stored_on_server is false")
	}
	if !strings.Contains(body, h.cfg.Server.Privacy.Cookies.Analytics.Description) || !strings.Contains(body, h.cfg.Server.Privacy.Cookies.Analytics.DescriptionSuffixNotSold) {
		t.Error("privacy page should describe configured analytics tracking")
	}
	if !strings.Contains(body, i18n.T("en", "privacy.analytics_provider")+": <strong>Matomo</strong>") {
		t.Error("privacy page should identify the configured analytics provider")
	}
	for _, expected := range []string{`id="cookie-preferences"`, `action="/server/consent"`, `name="csrf_token"`, `name="choice" value="save"`, `name="preferences"`, `name="analytics"`, `name="redirect"`} {
		if !strings.Contains(body, expected) {
			t.Errorf("privacy page is missing no-JavaScript cookie preference form field %q", expected)
		}
	}
}

// ---- Contact (GET) ----

func TestContactRendersWithoutSent(t *testing.T) {
	h := newPagesTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/server/contact", nil)
	w := httptest.NewRecorder()
	h.Contact(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	body := w.Body.String()
	cardStart := strings.Index(body, `<section class="section-card" aria-labelledby="contact-scope-heading">`)
	if cardStart < 0 {
		t.Fatal("contact scope card is missing")
	}
	scopeHeading := strings.Index(body, `id="contact-scope-heading"`)
	scopeNote := strings.Index(body, i18n.T("en", "contact.scope_note"))
	cardEnd := strings.Index(body[cardStart:], "</section>")
	if cardStart < 0 || scopeHeading < cardStart || scopeNote < cardStart || cardEnd < 0 || scopeNote > cardStart+cardEnd {
		t.Fatalf("contact scope note must be inside its labelled section card: %s", body)
	}
}

func TestContactRendersWithSentQueryParam(t *testing.T) {
	h := newPagesTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/server/contact?sent=1", nil)
	w := httptest.NewRecorder()
	h.Contact(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
}

func TestContactFormGoldenFieldSets(t *testing.T) {
	fieldRE := regexp.MustCompile(`<(?:input|textarea|select)[^>]*\bname="([^"]+)"[^>]*>`)
	tests := []struct {
		name string
		path string
		want []string
	}{
		{"abuse", "/server/contact?type=abuse", []string{"csrf_token", "type", "form_token", "website", "name", "email", "reported_url", "reason", "subject", "message", "captcha_answer", "captcha_id"}},
		{"dmca", "/server/contact?type=dmca", []string{"csrf_token", "type", "form_token", "website", "name", "email", "reported_url", "copyrighted_work", "good_faith", "accuracy", "signature", "subject", "message", "captcha_answer", "captcha_id"}},
		{"privacy", "/server/contact?type=privacy", []string{"csrf_token", "type", "form_token", "website", "name", "email", "request_kind", "subject", "message", "captcha_answer", "captcha_id"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newPagesTestHandler(t)
			h.SetSecurityStorage(newSchemaTestStore(t), []byte("contact-golden-test-secret"))
			r := httptest.NewRequest(http.MethodGet, tt.path, nil)
			w := httptest.NewRecorder()
			h.Contact(w, r)
			if w.Code != http.StatusOK {
				t.Fatalf("GET %s = %d: %s", tt.path, w.Code, w.Body.String())
			}
			formStart := strings.Index(w.Body.String(), `<form method="POST" action="/server/contact">`)
			if formStart < 0 {
				t.Fatal("contact form was not rendered")
			}
			formEnd := strings.Index(w.Body.String()[formStart:], "</form>")
			if formEnd < 0 {
				t.Fatal("contact form was not closed")
			}
			formHTML := w.Body.String()[formStart : formStart+formEnd]
			got := make([]string, 0)
			for _, match := range fieldRE.FindAllStringSubmatch(formHTML, -1) {
				got = append(got, match[1])
			}
			if strings.Join(got, ",") != strings.Join(tt.want, ",") {
				t.Fatalf("rendered form fields = %v, want %v", got, tt.want)
			}
			for _, name := range []string{"name", "email", "reported_url", "reason", "copyrighted_work", "good_faith", "accuracy", "signature", "request_kind", "subject", "message", "captcha_answer"} {
				if !strings.Contains(strings.Join(tt.want, ","), name) {
					continue
				}
				if !regexp.MustCompile(`<(?:input|textarea|select)[^>]*name="` + regexp.QuoteMeta(name) + `"[^>]*required`).MatchString(formHTML) {
					t.Errorf("required field %q does not have required attribute", name)
				}
			}
			for _, tag := range regexp.MustCompile(`(?is)<input\b[^>]*>`).FindAllString(formHTML, -1) {
				if strings.Contains(strings.ToLower(tag), `type="hidden"`) && regexp.MustCompile(`\brequired(?:\s|=|>)`).MatchString(tag) {
					t.Errorf("hidden field has required attribute: %s", tag)
				}
			}
		})
	}
}

func TestContactChooserGoldenHasNoFormFields(t *testing.T) {
	h := newPagesTestHandler(t)
	h.SetSecurityStorage(newSchemaTestStore(t), []byte("contact-chooser-test-secret"))
	w := httptest.NewRecorder()
	h.Contact(w, httptest.NewRequest(http.MethodGet, "/server/contact", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("chooser = %d: %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	mainStart, mainEnd := strings.Index(body, "<main"), strings.Index(body, "</main>")
	if mainStart < 0 || mainEnd <= mainStart {
		t.Fatal("contact chooser is missing main content")
	}
	main := body[mainStart:mainEnd]
	if regexp.MustCompile(`<(?:input|textarea|select)\b`).MatchString(main) {
		t.Fatal("contact chooser rendered a form field")
	}
	for _, path := range []string{"/server/contact?type=abuse", "/server/contact?type=dmca", "/server/contact?type=privacy"} {
		if !strings.Contains(main, `href="`+path+`"`) {
			t.Errorf("chooser is missing link %q", path)
		}
	}
}

func TestContactSubmitRejectsFieldsFromAnotherReportType(t *testing.T) {
	h := newPagesTestHandler(t)
	form := url.Values{
		"type":             {"abuse"},
		"name":             {"Reporter"},
		"email":            {"reporter@example.com"},
		"reported_url":     {"https://example.com/terms"},
		"reason":           {"terms_violation"},
		"subject":          {"Terms violation"},
		"message":          {"This page violates the terms."},
		"copyrighted_work": {"Not part of an abuse report"},
	}
	r := httptest.NewRequest(http.MethodPost, "/server/contact", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "http://example.com")
	w := httptest.NewRecorder()
	h.ContactSubmit(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("POST with a DMCA-only field returned %d, want 400: %s", w.Code, w.Body.String())
	}
}

func TestSecurityIDAcceptsPreviousInstallationSecretDuringGrace(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	current := bytes.Repeat([]byte{0x31}, 32)
	previous := bytes.Repeat([]byte{0x72}, 32)
	h := &PagesHandler{installationSecret: current}
	h.SetPreviousInstallationSecret(previous, now.Add(7*24*time.Hour))
	issuedBeforeRotation := securityIDForSecret(previous, now)
	if !h.validSecurityID(issuedBeforeRotation, now) {
		t.Fatal("security ID signed by the previous installation secret was rejected during grace")
	}
	if h.validSecurityID(issuedBeforeRotation, now.Add(7*24*time.Hour)) {
		t.Fatal("security ID signed by the previous installation secret remained valid after grace")
	}
}

func TestSecurityContactFormGoldenFieldSet(t *testing.T) {
	h := newPagesTestHandler(t)
	h.SetSecurityStorage(newSchemaTestStore(t), []byte("security-contact-golden-secret"))
	securityID := h.securityID(time.Now())
	if !h.validSecurityID(securityID, time.Now()) {
		t.Fatal("generated security ID was not accepted for the current validation window")
	}
	r := httptest.NewRequest(http.MethodGet, "/server/contact?security_id="+securityID, nil)
	w := httptest.NewRecorder()
	h.Contact(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("security form = %d: %s", w.Code, w.Body.String())
	}
	fieldRE := regexp.MustCompile(`<(?:input|textarea|select)[^>]*\bname="([^"]+)"[^>]*>`)
	formStart := strings.Index(w.Body.String(), `<form method="POST" action="/server/contact">`)
	if formStart < 0 {
		t.Fatal("security contact form was not rendered")
	}
	formEnd := strings.Index(w.Body.String()[formStart:], "</form>")
	if formEnd < 0 {
		t.Fatal("security contact form was not closed")
	}
	formHTML := w.Body.String()[formStart : formStart+formEnd]
	got := make([]string, 0)
	for _, match := range fieldRE.FindAllStringSubmatch(formHTML, -1) {
		got = append(got, match[1])
	}
	want := []string{"csrf_token", "security_id", "form_token", "website", "name", "email", "component", "endpoint", "severity", "summary", "steps", "impact", "suggested_fix", "researcher_gpg", "credit_preference", "credit_handle", "cve_requested", "disclosure_timeline", "coordinated_disclosure", "captcha_answer", "captcha_id"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("rendered security fields = %v, want %v", got, want)
	}
	for _, name := range []string{"name", "email", "component", "severity", "summary", "steps", "impact", "credit_preference", "coordinated_disclosure", "captcha_answer"} {
		if !regexp.MustCompile(`<(?:input|textarea|select)[^>]*name="` + regexp.QuoteMeta(name) + `"[^>]*required`).MatchString(formHTML) {
			t.Errorf("required security field %q does not have required attribute", name)
		}
	}
	for _, forbidden := range []string{"type", "subject", "message"} {
		if strings.Contains(strings.Join(got, ","), forbidden) {
			t.Errorf("security report form contains forbidden generic field %q", forbidden)
		}
	}
}

// ---- ContactSubmit ----

func TestContactSubmitBadForm(t *testing.T) {
	h := newPagesTestHandler(t)

	r := httptest.NewRequest(http.MethodPost, "/server/contact?a=%zz", strings.NewReader(""))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.ContactSubmit(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for an unparseable form, got %d", w.Code)
	}
}

func TestContactSubmitMissingFields(t *testing.T) {
	h := newPagesTestHandler(t)

	form := url.Values{"name": {"Alice"}}
	r := httptest.NewRequest(http.MethodPost, "/server/contact", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.ContactSubmit(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for an invalid legacy single-step submission, got %d", w.Code)
	}
	if strings.Contains(w.Body.String(), i18n.T("en", "contact.error_email_required")) {
		t.Error("invalid submissions must use the generic error response")
	}
}

func TestContactSubmitRejectsLegacySingleStepSubmission(t *testing.T) {
	h := newPagesTestHandler(t)

	form := url.Values{
		"name":    {"Alice"},
		"email":   {"alice@caslink.test"},
		"subject": {"Hello"},
		"message": {"This is a test message."},
	}
	r := httptest.NewRequest(http.MethodPost, "/server/contact", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.ContactSubmit(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 until the form contract is satisfied, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "" {
		t.Errorf("invalid submission unexpectedly redirected to %q", loc)
	}
}

func TestContactSubmitRequiresSameOriginBrowserContext(t *testing.T) {
	tests := []struct {
		name       string
		origin     string
		referer    string
		fetchSite  string
		wantOrigin bool
	}{
		{name: "missing browser context", wantOrigin: true},
		{name: "mismatched origin", origin: "https://attacker.example", fetchSite: "same-origin", wantOrigin: true},
		{name: "cross-site fetch metadata", origin: "http://example.com", fetchSite: "cross-site", wantOrigin: true},
		{name: "same origin", origin: "http://example.com", fetchSite: "same-origin"},
		{name: "same origin referer fallback", referer: "http://example.com/server/contact", fetchSite: "same-origin"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newPagesTestHandler(t)
			r := httptest.NewRequest(http.MethodPost, "/server/contact", strings.NewReader(url.Values{"type": {"privacy"}}.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tt.origin != "" {
				r.Header.Set("Origin", tt.origin)
			}
			if tt.referer != "" {
				r.Header.Set("Referer", tt.referer)
			}
			if tt.fetchSite != "" {
				r.Header.Set("Sec-Fetch-Site", tt.fetchSite)
			}
			w := httptest.NewRecorder()
			h.ContactSubmit(w, r)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("POST status = %d, want 400: %s", w.Code, w.Body.String())
			}
			gotOriginError := strings.Contains(w.Body.String(), "Please submit the form from this site")
			if gotOriginError != tt.wantOrigin {
				t.Fatalf("origin error = %v, want %v: %s", gotOriginError, tt.wantOrigin, w.Body.String())
			}
		})
	}
}

func TestContactSubmitRendersReviewWithoutDelivering(t *testing.T) {
	h := newPagesTestHandler(t)
	h.SetSecurityStorage(newSchemaTestStore(t), []byte("test-installation-secret"))
	h.cfg.Server.Pages.Contact.Antispam.MinFillSeconds = 0
	const captchaID = "contact-test-captcha"
	if err := h.store.InsertCaptchaChallenge(captchaID, h.captchaAnswerHash("42"), time.Now().UTC().Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	token, err := h.issueContactFormToken(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"type": {"privacy"}, "name": {"Alice"}, "email": {"alice@example.test"},
		"subject": {"Privacy request"}, "message": {"Please process my request."},
		"request_kind": {"other"}, "form_token": {token}, "captcha_id": {captchaID},
		"captcha_answer": {"42"},
	}
	r := httptest.NewRequest(http.MethodPost, "/server/contact?type=privacy", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "http://example.com")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	w := httptest.NewRecorder()
	h.ContactSubmit(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "review_token") {
		t.Fatalf("step-one response = %d %q, expected a review page", w.Code, w.Body.String())
	}
	if h.emailService != nil {
		t.Fatal("step one must not deliver email")
	}
}

func TestSecurityReportSubmitRendersReviewBeforePersistence(t *testing.T) {
	h := newPagesTestHandler(t)
	h.SetSecurityStorage(newSchemaTestStore(t), []byte("test-installation-secret"))
	h.cfg.Server.Pages.Contact.Antispam.MinFillSeconds = 0
	h.cfg.Server.Pages.Contact.Antispam.ReviewMinSeconds = 0
	const captchaID = "security-contact-test-captcha"
	if err := h.store.InsertCaptchaChallenge(captchaID, h.captchaAnswerHash("42"), time.Now().UTC().Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	token, err := h.issueContactFormToken(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	securityID := h.securityID(time.Now())
	if !h.validSecurityID(securityID, time.Now()) {
		t.Fatal("generated security ID was not accepted for the current validation window")
	}
	form := url.Values{
		"security_id": {securityID}, "name": {"Alice"}, "email": {"alice@example.test"},
		"component": {"Web UI"}, "endpoint": {"/server/contact"}, "severity": {"medium"},
		"summary": {"A test vulnerability"}, "steps": {"1. Open the page"}, "impact": {"Private data is exposed"},
		"coordinated_disclosure": {"on"}, "credit_preference": {"no"},
		"form_token": {token}, "captcha_id": {captchaID}, "captcha_answer": {"42"},
	}
	r := httptest.NewRequest(http.MethodPost, "http://caslink.casapps.us/server/contact", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "http://caslink.casapps.us")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	w := httptest.NewRecorder()
	h.ContactSubmit(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "review_token") {
		t.Fatalf("security step-one response = %d %q, expected a review page", w.Code, w.Body.String())
	}
	var reports int
	if err := h.store.ServerDB.QueryRow(`SELECT COUNT(*) FROM security_reports`).Scan(&reports); err != nil {
		t.Fatal(err)
	}
	if reports != 0 {
		t.Fatalf("step one persisted %d security reports before confirmation", reports)
	}
}

func TestSecurityReviewHiddenFieldsKeepSecurityModeServerOwned(t *testing.T) {
	securityFields := securityReviewHiddenFields(map[string]string{"security_id": "valid-id", "type": "security", "summary": "report"})
	if _, ok := securityFields["security_id"]; ok {
		t.Fatal("security review form exposed the one-shot security ID")
	}
	if _, ok := securityFields["type"]; ok {
		t.Fatal("security review form emitted a type field rejected by the security submission allowlist")
	}
	if securityFields["summary"] != "report" {
		t.Fatal("security review form omitted the report summary")
	}

	contactFields := securityReviewHiddenFields(map[string]string{"type": "abuse", "subject": "report"})
	if contactFields["type"] != "abuse" {
		t.Fatal("ordinary contact review form omitted its selected contact type")
	}
}

func TestSecurityReportStatusUsesLabelledSectionCard(t *testing.T) {
	h := newPagesTestHandler(t)
	st := newSchemaTestStore(t)
	h.SetSecurityStorage(st, []byte("security-status-test-secret"))
	const trackingID = "sec_0123456789abcdef"
	const token = "one-time-status-token"
	digest := sha256.Sum256([]byte(token))
	report := store.SecurityReport{
		TrackingID: trackingID, IDWindow: 1, Severity: "high", Component: "web", Status: "triaged",
		BodyEncrypted: "encrypted-body", BodyAlgorithm: "aes-256-gcm", ContactEncrypted: "encrypted-contact",
		CreditPreference: "no", TokenHash: hex.EncodeToString(digest[:]),
	}
	if err := st.InsertSecurityReport(report); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/server/security/report/"+trackingID+"?token="+url.QueryEscape(token), nil)
	r = withChiParam(r, "tracking_id", trackingID)
	w := httptest.NewRecorder()
	h.SecurityReportStatus(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("security report status code = %d, want %d: %s", w.Code, http.StatusOK, w.Body.String())
	}
	for _, want := range []string{`class="page-lead"`, `aria-labelledby="security-report-details-title"`, `<h2 id="security-report-details-title">Details</h2>`, trackingID} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("security report status page missing %q", want)
		}
	}
}

func TestSecurityReportStatusHeadDoesNotConsumeToken(t *testing.T) {
	h := newPagesTestHandler(t)
	st := newSchemaTestStore(t)
	h.SetSecurityStorage(st, []byte("security-status-head-test-secret"))
	const trackingID = "sec_0123456789abcdef"
	const token = "head-status-token"
	digest := sha256.Sum256([]byte(token))
	report := store.SecurityReport{
		TrackingID: trackingID, IDWindow: 1, Severity: "high", Component: "web", Status: "triaged",
		BodyEncrypted: "encrypted-body", BodyAlgorithm: "aes-256-gcm", ContactEncrypted: "encrypted-contact",
		CreditPreference: "no", TokenHash: hex.EncodeToString(digest[:]),
	}
	if err := st.InsertSecurityReport(report); err != nil {
		t.Fatal(err)
	}
	target := "/server/security/report/" + trackingID + "?token=" + url.QueryEscape(token)
	headRequest := httptest.NewRequest(http.MethodGet, target, nil)
	headRequest = headRequest.WithContext(routecontract.WithHeadRequest(headRequest.Context()))
	headRequest = withChiParam(headRequest, "tracking_id", trackingID)
	headResponse := httptest.NewRecorder()
	h.SecurityReportStatus(headResponse, headRequest)
	if headResponse.Code != http.StatusOK {
		t.Fatalf("HEAD status code = %d, want %d: %s", headResponse.Code, http.StatusOK, headResponse.Body.String())
	}
	getRequest := httptest.NewRequest(http.MethodGet, target, nil)
	getRequest = withChiParam(getRequest, "tracking_id", trackingID)
	getResponse := httptest.NewRecorder()
	h.SecurityReportStatus(getResponse, getRequest)
	if getResponse.Code != http.StatusOK {
		t.Fatalf("GET after HEAD = %d, want %d: %s", getResponse.Code, http.StatusOK, getResponse.Body.String())
	}
	reusedResponse := httptest.NewRecorder()
	h.SecurityReportStatus(reusedResponse, getRequest)
	if reusedResponse.Code != http.StatusNotFound {
		t.Fatalf("second GET = %d, want %d", reusedResponse.Code, http.StatusNotFound)
	}
}

func TestSecurityReportAPIRequiresSecondStepBeforePersistence(t *testing.T) {
	h := newPagesTestHandler(t)
	h.SetSecurityStorage(newSchemaTestStore(t), []byte("security-api-test-secret"))
	h.cfg.Server.Pages.Contact.Antispam.MinFillSeconds = 0
	formToken, err := h.issueContactFormToken(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	const captchaID = "security-contact-api-captcha"
	if err := h.store.InsertCaptchaChallenge(captchaID, h.captchaAnswerHash("42"), time.Now().UTC().Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{
		"security_id": h.securityID(time.Now()), "name": "Alice", "email": "alice@example.test",
		"component": "API", "endpoint": "/api/v1/server/contact", "severity": "low",
		"summary": "A test vulnerability", "steps": "1. Call the endpoint", "impact": "Data is exposed",
		"coordinated_disclosure": true, "credit_preference": "no", "captcha_id": captchaID, "captcha_answer": "42", "form_token": formToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.APIContact(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("security API step-one response = %d %q", w.Code, w.Body.String())
	}
	var response struct {
		OK   bool `json:"ok"`
		Data struct {
			Review      map[string]string `json:"review"`
			ReviewToken string            `json:"review_token"`
			FormToken   string            `json:"form_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode security API review: %v (%s)", err, w.Body.String())
	}
	if !response.OK || response.Data.ReviewToken == "" || response.Data.FormToken == "" || response.Data.Review["type"] != "security" || response.Data.Review["subject"] != "A test vulnerability" {
		t.Fatalf("security API did not return the required review: %+v; body=%s", response, w.Body.String())
	}
	var reports int
	if err := h.store.ServerDB.QueryRow(`SELECT COUNT(*) FROM security_reports`).Scan(&reports); err != nil {
		t.Fatal(err)
	}
	if reports != 0 {
		t.Fatalf("API step one persisted %d security reports before confirmation", reports)
	}
}

func TestContactFormTokenRejectsEarlyForgedExpiredAndReplayedValues(t *testing.T) {
	h := newPagesTestHandler(t)
	h.SetSecurityStorage(newSchemaTestStore(t), []byte("contact-form-token-test-secret"))
	h.cfg.Server.Pages.Contact.Antispam.MinFillSeconds = 3
	h.cfg.Server.Pages.Contact.Antispam.MaxAgeSeconds = 10
	now := time.Now()
	token, err := h.issueContactFormToken(now)
	if err != nil {
		t.Fatal(err)
	}
	if got := h.contactFormTokenError(token, now.Add(2*time.Second)); got != "fill_time" {
		t.Fatalf("early token error = %q, want fill_time", got)
	}
	if got := h.contactFormTokenError(token+"x", now.Add(4*time.Second)); got != "fill_time" {
		t.Fatalf("forged token error = %q, want fill_time", got)
	}
	if got := h.contactFormTokenError(token, now.Add(11*time.Second)); got != "fill_time" {
		t.Fatalf("expired token error = %q, want fill_time", got)
	}
	if got := h.contactFormTokenError(token, now.Add(4*time.Second)); got != "" {
		t.Fatalf("valid token error = %q, want empty", got)
	}
	if got := h.contactFormTokenError(token, now.Add(5*time.Second)); got != "replay" {
		t.Fatalf("replayed token error = %q, want replay", got)
	}
}

func TestContactReviewTokenRejectsChangedFields(t *testing.T) {
	h := newPagesTestHandler(t)
	h.SetSecurityStorage(newSchemaTestStore(t), []byte("contact-review-test-secret"))
	h.cfg.Server.Pages.Contact.Antispam.ReviewMinSeconds = 0
	fields := map[string]string{"type": "privacy", "email": "alice@example.test", "subject": "Privacy request", "message": "Please help"}
	token, err := h.createSecurityReview(fields)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2100 * time.Millisecond)
	changed := map[string]string{"type": "privacy", "email": "alice@example.test", "subject": "Changed", "message": "Please help"}
	signed, accepted := h.consumeSecurityReview(token, changed)
	if signed || accepted {
		t.Fatalf("changed review token result = signed:%v accepted:%v, want unsigned and rejected", signed, accepted)
	}
}

func TestContactContentAllowsOnlySameHostLinks(t *testing.T) {
	h := newPagesTestHandler(t)
	h.cfg.Server.Domains = []string{"caslink.casapps.us"}
	h.SetContactRouteExists(func(string) bool { return true })
	fields := map[string]string{"name": "Alice", "email": "alice@example.test", "subject": "Report", "message": "Please review https://caslink.casapps.us/links/abc"}
	if !h.validateContactContent(httptest.NewRequest(http.MethodPost, "http://caslink.casapps.us/server/contact", nil), "privacy", fields) {
		t.Fatal("same-host link was rejected")
	}
	fields["message"] = "Please review https://other.example.org/links/abc"
	if h.validateContactContent(httptest.NewRequest(http.MethodPost, "http://caslink.casapps.us/server/contact", nil), "privacy", fields) {
		t.Fatal("external link was accepted")
	}
}

func TestContactContentLinkPolicyByReportType(t *testing.T) {
	h := newPagesTestHandler(t)
	h.cfg.Server.Domains = []string{"caslink.casapps.us"}
	h.SetContactRouteExists(func(path string) bool { return path == "/links/abc" })
	r := httptest.NewRequest(http.MethodPost, "http://caslink.casapps.us/server/contact", nil)
	base := map[string]string{"name": "Alice", "email": "alice@example.test", "subject": "Report", "message": "Please review https://caslink.casapps.us/links/abc"}
	for _, kind := range []string{"abuse", "dmca", "privacy"} {
		t.Run(kind+"_same_host", func(t *testing.T) {
			fields := map[string]string{}
			for key, value := range base {
				fields[key] = value
			}
			if kind == "abuse" || kind == "dmca" {
				fields["reported_url"] = "https://caslink.casapps.us/links/abc"
			}
			if !h.validateContactContent(r, kind, fields) {
				t.Fatalf("same-host link rejected for %s report", kind)
			}
		})
		t.Run(kind+"_external_host", func(t *testing.T) {
			fields := map[string]string{}
			for key, value := range base {
				fields[key] = strings.ReplaceAll(value, "caslink.casapps.us", "other.example.org")
			}
			if kind == "abuse" || kind == "dmca" {
				fields["reported_url"] = "https://other.example.org/links/abc"
			}
			if h.validateContactContent(r, kind, fields) {
				t.Fatalf("external link accepted for %s report", kind)
			}
		})
	}
	security := map[string]string{"name": "Researcher", "email": "researcher@example.test", "subject": "Security report", "message": "Proof: https://other.example.org/advisory"}
	if !h.validateContactContent(r, "security", security) {
		t.Fatal("security report's external reference was rejected")
	}
}

func TestContactMarkupPolicyRejectsHTMLBBCodeAndEncodedMarkup(t *testing.T) {
	h := newPagesTestHandler(t)
	r := httptest.NewRequest(http.MethodPost, "http://caslink.casapps.us/server/contact", nil)
	for _, message := range []string{"<a href=\"https://caslink.casapps.us\">report</a>", "[url=https://caslink.casapps.us]report[/url]", "&lt;script&gt;alert(1)&lt;/script&gt;"} {
		t.Run(message, func(t *testing.T) {
			fields := map[string]string{"name": "Alice", "email": "alice@example.test", "subject": "Report", "message": message}
			if h.validateContactContent(r, "privacy", fields) {
				t.Fatal("markup was accepted in a plain-text contact report")
			}
			if !contactMarkupPresent(fields) {
				t.Fatal("markup rejection was not classified as markup")
			}
		})
	}
}

// ---- Terms ----

func TestTermsRenders(t *testing.T) {
	h := newPagesTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/server/terms", nil)
	w := httptest.NewRecorder()
	h.Terms(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	for _, expected := range []string{"Using Caslink means you accept these terms", "responsible for activity under your account", "bypass rate limits or access controls", "content you submit", "may suspend or end access", "without warranty of any kind", "text currently published on this page applies", "laws of the United States"} {
		if !strings.Contains(w.Body.String(), expected) {
			t.Errorf("terms page missing built-in clause %q", expected)
		}
	}
}

// ---- Consent (cookie banner) ----

// consentCookie returns the cookie_consent cookie set on the response, or nil.
func consentCookie(w *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == "cookie_consent" {
			return c
		}
	}
	return nil
}

func TestConsentAcceptSetsAllTrue(t *testing.T) {
	h := newPagesTestHandler(t)

	form := url.Values{"choice": {"accept"}, "redirect": {"/dashboard"}}
	r := httptest.NewRequest(http.MethodPost, "/server/consent", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Consent(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "/dashboard" {
		t.Errorf("expected redirect to /dashboard, got %q", loc)
	}
	c := consentCookie(w)
	if c == nil {
		t.Fatal("expected a cookie_consent cookie to be set")
	}
	if c.Path != "/" || c.MaxAge != 31536000 || c.SameSite != http.SameSiteLaxMode {
		t.Errorf("unexpected cookie attributes: path=%q maxage=%d samesite=%d", c.Path, c.MaxAge, c.SameSite)
	}
	raw, err := url.QueryUnescape(c.Value)
	if err != nil {
		t.Fatalf("cookie value not URL-escaped JSON: %v", err)
	}
	var st consentState
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		t.Fatalf("cookie value not valid JSON: %v", err)
	}
	if !st.Essential || !st.Preferences || !st.Analytics {
		t.Errorf("expected all consent flags true on accept, got %+v", st)
	}
	if st.Timestamp == 0 {
		t.Error("expected a non-zero timestamp")
	}
}

func TestConsentDeclineSetsEssentialOnly(t *testing.T) {
	h := newPagesTestHandler(t)

	form := url.Values{"choice": {"decline"}}
	r := httptest.NewRequest(http.MethodPost, "/server/consent", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Consent(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", w.Code)
	}
	if got := w.Header().Get("Clear-Site-Data"); got != `"cache", "storage"` {
		t.Fatalf("decline Clear-Site-Data=%q", got)
	}
	if loc := w.Header().Get("Location"); loc != "/" {
		t.Errorf("expected fallback redirect to /, got %q", loc)
	}
	c := consentCookie(w)
	if c == nil {
		t.Fatal("expected a cookie_consent cookie to be set")
	}
	raw, _ := url.QueryUnescape(c.Value)
	var st consentState
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		t.Fatalf("cookie value not valid JSON: %v", err)
	}
	if !st.Essential || st.Preferences || st.Analytics {
		t.Errorf("expected essential-only on decline, got %+v", st)
	}
}

func TestConsentSaveWithdrawalClearsSiteData(t *testing.T) {
	h := newPagesTestHandler(t)
	previous, err := json.Marshal(consentState{Essential: true, Preferences: true, Analytics: true, Timestamp: time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"choice": {"save"}, "preferences": {"on"}}
	r := httptest.NewRequest(http.MethodPost, "/server/consent", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(previous))})
	w := httptest.NewRecorder()
	h.Consent(w, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("consent withdrawal status=%d headers=%v", w.Code, w.Header())
	}
}

func TestConsentWithdrawalCanDisableSiteDataHeader(t *testing.T) {
	h := newPagesTestHandler(t)
	h.cfg.Web.Headers.ClearSiteDataOnConsentWithdrawal = false
	previous, err := json.Marshal(consentState{Essential: true, Preferences: true, Analytics: true, Timestamp: time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"choice": {"decline"}}
	r := httptest.NewRequest(http.MethodPost, "/server/consent", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(previous))})
	w := httptest.NewRecorder()
	h.Consent(w, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Clear-Site-Data") != "" {
		t.Fatalf("consent withdrawal status=%d headers=%v, want redirect without Clear-Site-Data", w.Code, w.Header())
	}
}

func TestConsentSaveHonorsGranularChoices(t *testing.T) {
	h := newPagesTestHandler(t)

	form := url.Values{"choice": {"save"}, "preferences": {"on"}}
	r := httptest.NewRequest(http.MethodPost, "/server/consent", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Consent(w, r)

	if got := w.Header().Get("Clear-Site-Data"); got != "" {
		t.Fatalf("first-time granular choice unexpectedly cleared site data: %q", got)
	}
	c := consentCookie(w)
	if c == nil {
		t.Fatal("expected a cookie_consent cookie to be set")
	}
	raw, _ := url.QueryUnescape(c.Value)
	var st consentState
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		t.Fatalf("cookie value not valid JSON: %v", err)
	}
	if !st.Essential || !st.Preferences || st.Analytics {
		t.Errorf("expected preferences on, analytics off, got %+v", st)
	}
}

func TestConsentRejectsProtocolRelativeRedirect(t *testing.T) {
	h := newPagesTestHandler(t)

	form := url.Values{"choice": {"accept"}, "redirect": {"//evil.invalid/phish"}}
	r := httptest.NewRequest(http.MethodPost, "/server/consent", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Consent(w, r)

	if loc := w.Header().Get("Location"); loc != "/" {
		t.Errorf("expected an open-redirect to be rejected in favor of /, got %q", loc)
	}
}

func TestConsentRejectsBackslashAndControlCharRedirect(t *testing.T) {
	h := newPagesTestHandler(t)

	cases := []string{
		`/\evil.invalid`,
		"/ok\r\nSet-Cookie: pwned=1",
		"/ok\nLocation: https://evil.invalid",
	}
	for _, dest := range cases {
		form := url.Values{"choice": {"accept"}, "redirect": {dest}}
		r := httptest.NewRequest(http.MethodPost, "/server/consent", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.Consent(w, r)

		if loc := w.Header().Get("Location"); loc != "/" {
			t.Errorf("redirect %q: expected rejection in favor of /, got %q", dest, loc)
		}
	}
}

func TestConsentAllowsPlainLocalPathRedirect(t *testing.T) {
	h := newPagesTestHandler(t)

	form := url.Values{"choice": {"accept"}, "redirect": {"/users/settings?tab=privacy"}}
	r := httptest.NewRequest(http.MethodPost, "/server/consent", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Consent(w, r)

	if loc := w.Header().Get("Location"); loc != "/users/settings?tab=privacy" {
		t.Errorf("expected local path with query preserved, got %q", loc)
	}
}

// ---- newPageData consent view ----

func TestNewPageDataRendersBannerWhenNoConsentCookie(t *testing.T) {
	cfg := config.DefaultConfig()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	d := newPageData(cfg, r, "Home", nil)

	if d.HasConsentCookie {
		t.Error("expected HasConsentCookie=false with no cookie present")
	}
	if d.Consent == nil {
		t.Fatal("expected a non-nil Consent view when the banner should render")
	}
	if d.Consent.AcceptText != "I Agree" || d.Consent.DeclineText != "Decline" {
		t.Errorf("unexpected banner button labels: %+v", d.Consent)
	}
	if d.CurrentPath != "/" {
		t.Errorf("expected CurrentPath=/, got %q", d.CurrentPath)
	}
}

func TestNewPageDataSkipsBannerWithConsentCookie(t *testing.T) {
	cfg := config.DefaultConfig()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":1704067200}`)})
	d := newPageData(cfg, r, "Home", nil)

	if !d.HasConsentCookie {
		t.Error("expected HasConsentCookie=true when the cookie is present")
	}
	if d.Consent != nil {
		t.Error("expected a nil Consent view when the banner is suppressed")
	}
}

func TestNewPageDataUsesSoldMessageWhenDataSold(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Privacy.Data.Sold = true
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	d := newPageData(cfg, r, "Home", nil)

	if d.Consent == nil {
		t.Fatal("expected a non-nil Consent view")
	}
	if !strings.Contains(d.Consent.Message, "may be shared with or sold") {
		t.Errorf("expected the data-sold message, got %q", d.Consent.Message)
	}
	if !d.Consent.DataSold {
		t.Error("expected DataSold=true on the view")
	}
}

func TestPreferencesRendersThemeAndLanguageControls(t *testing.T) {
	h := newPagesTestHandler(t)
	h.cfg.Server.Users.Enabled = true
	r := httptest.NewRequest(http.MethodGet, "/server/preferences", nil)
	r.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	consent, _ := json.Marshal(consentState{Essential: true, Preferences: true, Timestamp: time.Now().Unix()})
	r.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(consent))})
	w := httptest.NewRecorder()
	h.Preferences(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	for _, want := range []string{`id="theme"`, `id="lang"`, `value="light" selected`, `name="csrf_token"`, `href="/server/preferences/tokens"`, `href="/server/preferences/sync"`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("preferences page missing %q", want)
		}
	}
}

func TestPreferencesHidesDisabledCookieCategoriesAndShowsGPCNotice(t *testing.T) {
	h := newPagesTestHandler(t)
	h.cfg.Server.Privacy.Cookies.Preferences.Enabled = false
	h.cfg.Server.Privacy.Cookies.Analytics.Enabled = false
	r := httptest.NewRequest(http.MethodGet, "/server/preferences", nil)
	r.Header.Set("Sec-GPC", "1")
	r = r.WithContext(requestprivacy.WithSignals(r.Context(), requestprivacy.Signals{GPCOptOut: true}))
	w := httptest.NewRecorder()
	h.Preferences(w, r)
	body := w.Body.String()
	if !strings.Contains(body, i18n.T("en", "privacy.gpc_notice")) {
		t.Error("preferences page must disclose the received GPC signal")
	}
	if strings.Contains(body, `id="preferences"`) || strings.Contains(body, `id="analytics"`) {
		t.Error("disabled cookie categories must not be offered")
	}
}

func TestRegisteredPreferencePagesFollowEnabledFeaturesAndLocale(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Users.Enabled = false
	pages := RegisteredPreferencePages(cfg, "en")
	if len(pages) != 1 || pages[0].Path != "/server/preferences/sync" {
		t.Fatalf("pages without users = %+v", pages)
	}
	cfg.Server.Users.Enabled = true
	pages = RegisteredPreferencePages(cfg, "fr")
	if len(pages) != 2 || pages[0].Path != "/server/preferences/tokens" || pages[1].Path != "/server/preferences/sync" {
		t.Fatalf("pages with users = %+v", pages)
	}
	if pages[0].Title != "Jetons API" || pages[0].Description == "" {
		t.Fatalf("localized token page = %+v", pages[0])
	}
}

func TestRegisteredHubPagesUseDeclaredOrder(t *testing.T) {
	enabled := func(*config.ServerConfig) bool { return true }
	registry := []hubPageDefinition{
		{Hub: "help", Path: "/server/help/later", TitleKey: "help.mcp.page_title", DescriptionKey: "help.mcp.page_intro", Order: 20, Enabled: enabled},
		{Hub: "help", Path: "/server/help/first", TitleKey: "help.mcp.page_title", DescriptionKey: "help.mcp.page_intro", Order: 10, Enabled: enabled},
	}
	pages := registeredHubPagesFrom(registry, config.DefaultConfig(), "help", "en")
	if len(pages) != 2 || pages[0].Path != "/server/help/first" || pages[1].Path != "/server/help/later" {
		t.Fatalf("registered help pages do not follow declared order: %+v", pages)
	}
}

func TestRegisteredHubPageRegistriesFollowEnabledFeaturesAndExcludeActions(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Users.Enabled = false
	registries, err := RegisteredHubPageRegistries(cfg)
	if err != nil {
		t.Fatalf("RegisteredHubPageRegistries() error = %v", err)
	}
	if len(registries) != 2 {
		t.Fatalf("hub registry count = %d, want Help and Preferences registries", len(registries))
	}
	helpPages := registries[0].Pages()
	if len(helpPages) != 1 || helpPages[0].Path != "/server/help/mcp" {
		t.Fatalf("Help registry pages = %+v", helpPages)
	}
	preferencePages := registries[1].Pages()
	if len(preferencePages) != 1 || preferencePages[0].Path != "/server/preferences/sync" {
		t.Fatalf("Preferences registry without user accounts = %+v", preferencePages)
	}
	for _, page := range append(helpPages, preferencePages...) {
		if page.Path == "/server/preferences/sync/import" {
			t.Fatal("GET import action must not be registered as a rendered page")
		}
	}
	cfg.Server.Users.Enabled = true
	registries, err = RegisteredHubPageRegistries(cfg)
	if err != nil {
		t.Fatalf("RegisteredHubPageRegistries() with user accounts error = %v", err)
	}
	preferencePages = registries[1].Pages()
	if len(preferencePages) != 2 {
		t.Fatalf("Preferences registry with user accounts = %+v", preferencePages)
	}
	if preferencePages[0].Path != "/server/preferences/tokens" || preferencePages[1].Path != "/server/preferences/sync" {
		t.Fatalf("global Preferences registry order = %+v", preferencePages)
	}
}

func TestSavePreferencesThemeToggleOnlyUpdatesTheme(t *testing.T) {
	h := newPagesTestHandler(t)
	form := url.Values{"action": {"theme"}, "theme": {"light"}, "redirect": {"/server/about"}}
	r := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	consent, _ := json.Marshal(consentState{Essential: true, Preferences: true, Timestamp: time.Now().Unix()})
	r.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(consent))})
	w := httptest.NewRecorder()
	h.SavePreferences(w, r)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", w.Code)
	}
	if got := w.Header().Get("Location"); got != "/server/about" {
		t.Errorf("expected return to originating page, got %q", got)
	}
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == "theme" && cookie.Value == "light" {
			return
		}
	}
	t.Fatal("expected light theme cookie")
}

func TestSavePreferencesResetClearsSiteData(t *testing.T) {
	h := newPagesTestHandler(t)
	form := url.Values{"action": {"reset"}}
	r := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.SavePreferences(w, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Clear-Site-Data") != `"storage"` {
		t.Fatalf("preference reset status=%d headers=%v", w.Code, w.Header())
	}
}

func TestSavePreferencesConsentWithdrawalClearsSiteData(t *testing.T) {
	h := newPagesTestHandler(t)
	previous, err := json.Marshal(consentState{Essential: true, Preferences: true, Analytics: true, Timestamp: time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"consent_form": {"1"}, "consent_preferences": {"on"}}
	r := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(previous))})
	w := httptest.NewRecorder()
	h.SavePreferences(w, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("preference consent withdrawal status=%d headers=%v", w.Code, w.Header())
	}
}

func TestSavePreferencesThemeCycleFormNeedsOnlyCSRFAndTheme(t *testing.T) {
	h := newPagesTestHandler(t)
	form := url.Values{"csrf_token": {"test-token"}, "theme": {"light"}}
	r := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Referer", "http://example.com/server/about")
	w := httptest.NewRecorder()
	h.SavePreferences(w, r)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", w.Code)
	}
	if got := w.Header().Get("Location"); got != "/server/about" {
		t.Fatalf("theme cycle returned to %q", got)
	}
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == "theme" && cookie.Value == "light" {
			return
		}
	}
	t.Fatal("expected theme cycle to set the guest theme cookie without consent state")
}

func TestSavePreferencesThemeCyclePersistsForSignedInUser(t *testing.T) {
	st := newSchemaTestStore(t)
	authService := service.NewAuthService(st)
	user, err := authService.RegisterUser(context.Background(), "theme-cycle-user", "theme-cycle@caslink.test", "Valid-password-123")
	if err != nil {
		t.Fatalf("register user: %v", err)
	}
	h := newPagesTestHandler(t)
	h.SetSecurityStorage(st, []byte("test-installation-secret"))
	form := url.Values{"csrf_token": {"test-token"}, "theme": {"light"}}
	r := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Referer", "http://example.com/users/settings")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.SavePreferences(w, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/users/settings" {
		t.Fatalf("theme cycle response = %d %q", w.Code, w.Header().Get("Location"))
	}
	prefs, err := authService.GetUserAppearancePreferences(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("load appearance preferences: %v", err)
	}
	if prefs.Theme != "light" {
		t.Fatalf("stored user theme = %q, want light", prefs.Theme)
	}
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == "theme" {
			t.Fatal("signed-in theme cycle must store the preference in the user record, not a guest cookie")
		}
	}
}

func TestSavePreferencesRejectsInvalidTheme(t *testing.T) {
	h := newPagesTestHandler(t)
	form := url.Values{"action": {"theme"}, "theme": {"system"}}
	r := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.SavePreferences(w, r)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect after dropping invalid preference, got %d", w.Code)
	}
}

// ---- JSON API handlers ----

func TestAPIAboutReturnsJSON(t *testing.T) {
	h := newPagesTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/api/v1/server/about", nil)
	w := httptest.NewRecorder()
	h.APIAbout(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	var env struct {
		OK   bool                   `json:"ok"`
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("failed to decode JSON body: %v", err)
	}
	if !env.OK {
		t.Fatalf("expected ok=true, got %v", env.OK)
	}
	if env.Data["name"] != "Caslink" {
		t.Errorf("expected name=Caslink, got %v", env.Data["name"])
	}
	if env.Data["version"] != "1.2.3" {
		t.Errorf("expected version=1.2.3, got %v", env.Data["version"])
	}
}

func TestAPIHelpReturnsJSON(t *testing.T) {
	h := newPagesTestHandler(t)
	h.cfg.Server.Domains = []string{"caslink.casapps.us"}
	h.cfg.Server.SSL.Enabled = true

	r := httptest.NewRequest(http.MethodGet, "http://caslink.casapps.us/api/v1/server/help", nil)
	w := httptest.NewRecorder()
	h.APIHelp(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	var env struct {
		OK   bool                   `json:"ok"`
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("failed to decode JSON body: %v", err)
	}
	if !env.OK {
		t.Fatalf("expected ok=true, got %v", env.OK)
	}
	if env.Data["api_base"] != "http://caslink.casapps.us" {
		t.Errorf("expected api_base=http://caslink.casapps.us for this HTTP request, got %v", env.Data["api_base"])
	}
	if torEnabled, ok := env.Data["tor_enabled"].(bool); !ok || torEnabled {
		t.Errorf("expected tor_enabled=false with a nil Tor manager, got %v", env.Data["tor_enabled"])
	}
	if env.Data["title"] == "" || env.Data["content"] == "" || env.Data["format"] != "markdown" {
		t.Errorf("expected complete help content fields, got %#v", env.Data)
	}
	pages, ok := env.Data["pages"].([]interface{})
	if !ok || len(pages) != 1 || pages[0].(map[string]interface{})["path"] != "/server/help/mcp" {
		t.Errorf("expected the registered MCP help page, got %#v", env.Data["pages"])
	}
}

func TestAPIPrivacyReturnsJSON(t *testing.T) {
	h := newPagesTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/api/v1/server/privacy", nil)
	w := httptest.NewRecorder()
	h.APIPrivacy(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	var env struct {
		OK   bool                   `json:"ok"`
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("failed to decode JSON body: %v", err)
	}
	if !env.OK {
		t.Fatalf("expected ok=true, got %v", env.OK)
	}
	summary, ok := env.Data["summary"].(map[string]interface{})
	if !ok || summary["data_sold"] != false {
		t.Errorf("expected summary.data_sold=false, got %v", env.Data["summary"])
	}
	for _, key := range []string{"summary", "cookies", "data", "tracking", "retention", "third_party", "content"} {
		if _, ok := env.Data[key]; !ok {
			t.Errorf("privacy API is missing %q", key)
		}
	}
}

func TestAPIPrivacyReturnsLocalizedBuiltInText(t *testing.T) {
	h := newPagesTestHandler(t)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/privacy?lang=es", nil)
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.APIPrivacy)).ServeHTTP(response, request)
	var envelope struct {
		Data struct {
			Content map[string]string `json:"content"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode privacy API response: %v", err)
	}
	for _, key := range []string{"data_collection", "data_usage", "data_security"} {
		if strings.Contains(envelope.Data.Content[key], "We collect only what is necessary") || envelope.Data.Content[key] == "" {
			t.Errorf("privacy API content %q is empty or untranslated: %q", key, envelope.Data.Content[key])
		}
	}
}

func TestAPITermsReturnsJSON(t *testing.T) {
	h := newPagesTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/api/v1/server/terms", nil)
	w := httptest.NewRecorder()
	h.APITerms(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	var env struct {
		OK   bool                   `json:"ok"`
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("failed to decode JSON body: %v", err)
	}
	if !env.OK {
		t.Fatalf("expected ok=true, got %v", env.OK)
	}
	if env.Data["title"] != "Terms of Service" {
		t.Errorf("expected title=Terms of Service, got %v", env.Data["title"])
	}
	if env.Data["format"] != "markdown" || !strings.Contains(env.Data["content"].(string), "Governing Law") || !strings.Contains(env.Data["content"].(string), "Account Terms") || !strings.Contains(env.Data["content"].(string), "Termination") {
		t.Errorf("terms API did not return the built-in markdown terms: %+v", env.Data)
	}
}

func TestAPIContactInvalidJSON(t *testing.T) {
	h := newPagesTestHandler(t)

	r := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader("{not-json"))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.APIContact(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid JSON, got %d", w.Code)
	}

	var body map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("failed to decode JSON body: %v", err)
	}
	if body["ok"] != false {
		t.Errorf("expected ok=false, got %v", body["ok"])
	}
}

func TestAPIContactMissingFields(t *testing.T) {
	h := newPagesTestHandler(t)

	r := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader(`{"name":"Alice"}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.APIContact(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing form contract fields, got %d", w.Code)
	}

	var body map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("failed to decode JSON body: %v", err)
	}
	msg, _ := body["message"].(string)
	if msg != "Your message could not be sent" {
		t.Errorf("unexpected validation message %q", msg)
	}
}

func TestAPIContactSuccess(t *testing.T) {
	h := newPagesTestHandler(t)

	body := `{"name":"Alice","email":"alice@caslink.test","subject":"Hello","message":"A test message."}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.APIContact(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for a submission without form tokens and review step, got %d", w.Code)
	}

	var env map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("failed to decode JSON body: %v", err)
	}
	if env["ok"] != false {
		t.Fatalf("expected ok=false, got %v", env["ok"])
	}
	if strings.Contains(compactJSONForTest(t, w.Body.String()), `"sent":true`) {
		t.Error("invalid single-step submission was accepted")
	}
}

func TestPageUtilityHelpers(t *testing.T) {
	t.Run("operator content resolution", func(t *testing.T) {
		for _, test := range []struct {
			value any
			lang  string
			want  string
			ok    bool
		}{
			{"plain", "en", "plain", true},
			{map[string]any{"fr": "français", "default": "default"}, "fr-CA", "français", true},
			{map[string]string{"en": "English"}, "en-US", "English", true},
			{map[any]any{"default": "fallback"}, "zz", "fallback", true},
			{map[string]any{"en": 42}, "en", "", false},
			{42, "en", "", false},
		} {
			got, ok := resolveOperatorBody(test.value, test.lang)
			if got != test.want || ok != test.ok {
				t.Errorf("resolveOperatorBody(%v, %q) = %q, %v; want %q, %v", test.value, test.lang, got, ok, test.want, test.ok)
			}
		}
	})

	t.Run("format and heading mapping", func(t *testing.T) {
		for input, want := range map[string]string{"md": "markdown", "markdown": "markdown", "txt": "text", "text": "text", "html": "html", "unknown": "markdown"} {
			if got := operatorAPIFormat(input); got != want {
				t.Errorf("operatorAPIFormat(%q) = %q, want %q", input, got, want)
			}
		}
		if got := shiftOperatorHeadings("<h1>A</h1><h4>B</h4><h6>C</h6>"); got != "<h3>A</h3><h6>B</h6><h6>C</h6>" {
			t.Fatalf("shifted headings = %q", got)
		}
	})

	t.Run("preference values and redirects", func(t *testing.T) {
		if !hasValidPreference(url.Values{"theme": {"dark"}}) || !hasValidPreference(url.Values{"lang": {"fr-CA"}}) || !hasValidPreference(url.Values{"caslink_pref_density": {"compact"}}) {
			t.Fatal("valid preference values were rejected")
		}
		if hasValidPreference(url.Values{"theme": {"neon"}}) || hasValidPreference(url.Values{"caslink_pref_bad-key": {"x"}}) || hasValidPreference(url.Values{"theme": {}}) {
			t.Fatal("invalid preference values were accepted")
		}
		for input, wantOK := range map[string]bool{"/account?tab=security": true, "//evil.test/": false, "https://evil.test/": false, "/\\evil": false, "/ok\r\nX-Test: yes": false} {
			_, ok := safePreferenceRedirect(input)
			if ok != wantOK {
				t.Errorf("safePreferenceRedirect(%q) accepted=%v, want %v", input, ok, wantOK)
			}
		}
		if !isPreferencesActionRoute("/server/preferences/sync?code=x") || isPreferencesActionRoute("/server/help") {
			t.Fatal("preference action route classification is incorrect")
		}
		r := httptest.NewRequest(http.MethodPost, "/server/preferences?redirect=%2Fprofile", nil)
		r.Host = "caslink.test"
		if got := preferenceRedirectTarget(r, "/fallback"); got != "/profile" {
			t.Fatalf("form redirect = %q", got)
		}
		r = httptest.NewRequest(http.MethodPost, "/", nil)
		r.Host = "caslink.test"
		r.Header.Set("Referer", "https://caslink.test/account")
		if got := preferenceRedirectTarget(r, "/fallback"); got != "/account" {
			t.Fatalf("same-host referer = %q", got)
		}
		r.Header.Set("Referer", "https://evil.test/account")
		if got := preferenceRedirectTarget(r, "/fallback"); got != "/fallback" {
			t.Fatalf("external referer = %q", got)
		}
	})

	t.Run("contact helpers", func(t *testing.T) {
		first := contactDuplicateKey(map[string]string{"email": " Alice@Example.test ", "subject": "Hello  there", "message": " Hi "})
		second := contactDuplicateKey(map[string]string{"email": "alice@example.test", "subject": "hello there", "message": "hi"})
		if first != second || len(first) != 64 {
			t.Fatalf("duplicate keys should normalize fields: %q != %q", first, second)
		}
		h := newPagesTestHandler(t)
		now := time.Now()
		reservation, reserved := h.reserveContactDuplicate(first, now, time.Hour)
		if !reserved || reservation.IsZero() {
			t.Fatal("first report did not reserve its duplicate key")
		}
		if _, reserved := h.reserveContactDuplicate(first, now, time.Hour); reserved {
			t.Fatal("duplicate report reserved a key before the delivery result")
		}
		h.releaseContactDuplicate(first, reservation)
		if _, reserved := h.reserveContactDuplicate(first, now, time.Hour); !reserved {
			t.Fatal("failed delivery reservation was not released for a retry")
		}
		if !contactMarkupPresent(map[string]string{"message": "&lt;script&gt;"}) || contactMarkupPresent(map[string]string{"message": "plain text"}) {
			t.Fatal("contact markup detection failed")
		}
		for input, want := range map[time.Duration]string{0: "1", time.Millisecond: "1", time.Second: "1", time.Second + 1: "2", 3 * time.Second: "3"} {
			if got := retryAfterSeconds(input); got != want {
				t.Errorf("retryAfterSeconds(%v) = %q, want %q", input, got, want)
			}
		}
	})

	t.Run("preference token feature flag", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Server.Users.Enabled = false
		if PreferenceTokensEnabled(cfg) {
			t.Fatal("token preferences enabled when user feature is disabled")
		}
		cfg.Server.Users.Enabled = true
		if !PreferenceTokensEnabled(cfg) || PreferenceTokensEnabled(nil) {
			t.Fatal("token preferences feature flag did not follow configuration")
		}
	})
}
