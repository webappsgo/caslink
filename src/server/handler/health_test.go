package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	i2psvc "github.com/webappsgo/caslink/src/server/service/i2p"
	"github.com/webappsgo/caslink/src/server/store"
	"github.com/webappsgo/caslink/src/server/tmpl"
	apktor "github.com/webappsgo/caslink/src/tor"
)

// decodeHealthResponse decodes the bare health object required by PART 13.
func decodeHealthResponse(t *testing.T, body []byte) HealthResponse {
	t.Helper()
	var health HealthResponse
	if err := json.Unmarshal(body, &health); err != nil {
		t.Fatalf("decode health object failed: %v", err)
	}
	if health.Status == "" {
		t.Fatalf("expected bare health object, body=%s", body)
	}
	return health
}

func apiHealthRequest(path string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.Header.Set("Accept", "application/json")
	return r
}

// TestFormatUptime covers the minutes-only, hours-only, and days branches.
func TestFormatUptime(t *testing.T) {
	tests := []struct {
		name string
		d    time.Duration
		want string
	}{
		{"minutes only", 5 * time.Minute, "5m"},
		{"hours and minutes", 2*time.Hour + 30*time.Minute, "2h 30m"},
		{"days hours minutes", 26*time.Hour + 10*time.Minute, "1d 2h 10m"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := formatUptime(tt.d); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestClusterHealthStatusRequiresRecentLocalHeartbeatAndHealthyPeers(t *testing.T) {
	now := time.Date(2026, time.December, 30, 12, 0, 0, 0, time.UTC)
	local := service.ClusterNode{ID: "local", Status: "healthy", LastHeartbeat: now.Add(-time.Minute)}
	peer := service.ClusterNode{ID: "peer", Status: "healthy", LastHeartbeat: now.Add(-time.Minute)}
	tests := []struct {
		name        string
		nodes       []service.ClusterNode
		heartbeatOK bool
		want        string
	}{
		{name: "healthy cluster", nodes: []service.ClusterNode{local, peer}, heartbeatOK: true, want: "connected"},
		{name: "failed local heartbeat write", nodes: []service.ClusterNode{local, peer}, heartbeatOK: false, want: "disconnected"},
		{name: "missing local node", nodes: []service.ClusterNode{peer}, heartbeatOK: true, want: "disconnected"},
		{name: "stale local heartbeat", nodes: []service.ClusterNode{{ID: "local", Status: "offline", LastHeartbeat: now.Add(-90 * time.Second)}, peer}, heartbeatOK: true, want: "disconnected"},
		{name: "degraded peer", nodes: []service.ClusterNode{local, {ID: "peer", Status: "degraded", LastHeartbeat: now}}, heartbeatOK: true, want: "degraded"},
		{name: "offline peer", nodes: []service.ClusterNode{local, {ID: "peer", Status: "offline", LastHeartbeat: now.Add(-2 * time.Minute)}}, heartbeatOK: true, want: "degraded"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := clusterHealthStatus(test.nodes, "local", test.heartbeatOK, now); got != test.want {
				t.Fatalf("clusterHealthStatus() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestAPIHealthReportsRateLimitCacheFallbackAsDegraded(t *testing.T) {
	st := newSchemaTestStore(t)
	st.SetCacheFallback(true)
	handler := APIHealthHandler("1.0.0", "abc123", "2026-01-01", "production", st, nil, nil)
	request := apiHealthRequest("/server/healthz")
	response := httptest.NewRecorder()
	handler(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	health := decodeHealthResponse(t, response.Body.Bytes())
	if health.Status != "degraded" || health.Checks.Cache != "error" || !health.Features.Cache.Fallback {
		t.Fatalf("cache fallback health = status %q, check %q, fallback %v", health.Status, health.Checks.Cache, health.Features.Cache.Fallback)
	}
}

// TestHealthHandlerFallbackDoesNotClaimHealthWithoutAStore verifies that the
// no-page fallback reports its unavailable database as unhealthy.
func TestHealthHandlerFallbackDoesNotClaimHealthWithoutAStore(t *testing.T) {
	handler := HealthHandler("1.0.0", "abc123", "2026-01-01", "production")

	r := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	w := httptest.NewRecorder()
	handler(w, r)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", w.Code)
	}
	if got := w.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/plain") {
		t.Errorf("expected plain-text fallback, got %q", got)
	}
	if !strings.Contains(w.Body.String(), "unhealthy") || !strings.Contains(w.Body.String(), "Database") {
		t.Errorf("fallback did not report unavailable health: %s", w.Body.String())
	}
}

func TestHealthHandlerAcceptsPlainText(t *testing.T) {
	handler := HealthHandler("1.0.0", "abc123", "2026-01-01", "production")
	r := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	r.Header.Set("Accept", "text/plain")
	w := httptest.NewRecorder()
	handler(w, r)
	if got := w.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/plain") {
		t.Fatalf("Content-Type = %q, want text/plain", got)
	}
	if !strings.Contains(w.Body.String(), "Status:") || !strings.Contains(w.Body.String(), "unhealthy") || !strings.Contains(w.Body.String(), "Database:") {
		t.Fatalf("health text is missing expected status or database data: %s", w.Body.String())
	}
}

func TestMaintenanceHealthHTMLLocalizesLabelsAndIncludesLanguage(t *testing.T) {
	pages := newPagesTestHandler(t)
	handler := MaintenanceHealthHandler("1.0.0", "abc123", "2026-01-01T00:00:00Z", "production", nil, pages)
	r := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	r.Header.Set("Accept", "text/html")
	r.Header.Set("Accept-Language", "fr")
	w := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(handler)).ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("maintenance health status = %d, want 503", w.Code)
	}
	for _, want := range []string{`lang="fr"`, `class="status-banner`, `id="health-version"`, `id="health-checks"`, "Maintenance", "Échec de la connexion à la base de données", `class="badge badge-production"`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("localized maintenance health page missing %q", want)
		}
	}
	if strings.Contains(w.Body.String(), "The database is unavailable") {
		t.Fatal("maintenance health page exposed English copy for French")
	}
}

func TestHealthHandlerUsesBrowserDefaultForUnknownAgent(t *testing.T) {
	handler := HealthHandler("1.0.0", "abc123", "2026-01-01", "production", newPagesTestHandler(t))
	r := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	r.Header.Set("User-Agent", "Mozilla/5.0 ExampleBrowser/1.0")
	w := httptest.NewRecorder()
	handler(w, r)
	if got := w.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/html") {
		t.Fatalf("Content-Type = %q, want text/html for an unrecognized browser", got)
	}
}

func TestHealthHandlerExplicitHTMLOverridesHTTPToolDetection(t *testing.T) {
	handler := HealthHandler("1.0.0", "abc123", "2026-01-01", "production", newPagesTestHandler(t))
	r := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	r.Header.Set("User-Agent", "curl/8.7.1")
	r.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()
	handler(w, r)
	if got := w.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/html") {
		t.Fatalf("Content-Type = %q, want text/html when explicitly requested", got)
	}
}

func TestHealthFrontendNegotiatesByAcceptAndClientType(t *testing.T) {
	renderer, err := tmpl.New()
	if err != nil {
		t.Fatal(err)
	}
	pages := NewPagesHandler(config.DefaultConfig(), renderer, "1.0.0", "2026-01-01", "https://example.invalid", nil)
	api := APIHealthHandler("1.0.0", "abc123", "2026-01-01", "production", nil, nil, nil)
	frontend := HealthFrontendHandler(pages, api, HealthHandler("1.0.0", "abc123", "2026-01-01", "production"))
	for _, test := range []struct {
		name        string
		userAgent   string
		accept      string
		contentType string
	}{
		{name: "unknown client defaults to HTML", userAgent: "ExampleBrowser/1.0", contentType: "text/html"},
		{name: "HTTP tool defaults to text", userAgent: "curl/8.7.1", contentType: "text/plain"},
		{name: "explicit HTML overrides HTTP tool", userAgent: "curl/8.7.1", accept: "text/html", contentType: "text/html"},
		{name: "explicit JSON overrides HTTP tool", userAgent: "curl/8.7.1", accept: "application/json", contentType: "application/json"},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
			r.Header.Set("User-Agent", test.userAgent)
			if test.accept != "" {
				r.Header.Set("Accept", test.accept)
			}
			w := httptest.NewRecorder()
			frontend.ServeHTTP(w, r)
			if got := w.Header().Get("Content-Type"); !strings.HasPrefix(got, test.contentType) {
				t.Fatalf("Content-Type = %q, want %q", got, test.contentType)
			}
			if test.contentType == "application/json" {
				decodeHealthResponse(t, w.Body.Bytes())
			}
		})
	}
}

func TestHealthFrontendUsesSharedPageShell(t *testing.T) {
	renderer, err := tmpl.New()
	if err != nil {
		t.Fatal(err)
	}
	pages := NewPagesHandler(config.DefaultConfig(), renderer, "1.0.0", "2026-01-01", "https://example.invalid", nil)
	api := APIHealthHandlerWithBlocklists("1.0.0", "abc123", "2026-01-01", "production", nil, nil, nil, false, true, true, nil, func() map[string]string {
		return map[string]string{"blocklist_firehol_level1": "degraded"}
	})
	frontend := HealthFrontendHandler(pages, api, HealthHandler("1.0.0", "abc123", "2026-01-01", "production"))

	r := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	r.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()
	frontend.ServeHTTP(w, r)
	body := w.Body.String()
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 for unavailable database", w.Code)
	}
	if !strings.Contains(body, "site-header") || !strings.Contains(body, "id=\"main-content\"") {
		t.Fatalf("health page does not use the shared shell: %s", body)
	}
	if !strings.Contains(body, "🛡️ Blocklist: firehol_level1") || !strings.Contains(body, "Degraded") || strings.Contains(body, "blocklist_firehol_level1") {
		t.Fatalf("health page omitted localized dynamic blocklist status or exposed its key: %s", body)
	}
	if got := strings.Count(body, `class="section-card"`); got != 5 {
		t.Fatalf("health section-card count = %d, want five when clustering is disabled", got)
	}
}

func TestHealthFrontendShowsRestartRequiredSettings(t *testing.T) {
	renderer, err := tmpl.New()
	if err != nil {
		t.Fatal(err)
	}
	pages := NewPagesHandler(config.DefaultConfig(), renderer, "1.0.0", "2026-01-01", "https://example.invalid", nil)
	st := newSchemaTestStore(t)
	api, _ := APIHealthHandlerWithRuntimeStateAndRefresh("1.0.0", "abc123", "2026-01-01", "production", st, nil, nil, false, false, false, nil, nil, nil, func() []string {
		return []string{"ssl.enabled", "server.port"}
	})
	frontend := HealthFrontendHandler(pages, api, HealthHandler("1.0.0", "abc123", "2026-01-01", "production"))
	request := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	frontend.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("HTML health status = %d, want 200", response.Code)
	}
	body := response.Body.String()
	for _, expected := range []string{"Restart required", "server.port", "ssl.enabled", "status-banner status-warning"} {
		if !strings.Contains(body, expected) {
			t.Errorf("HTML health response omitted %q", expected)
		}
	}
}

func TestAPIHealthHandlerAcceptsPlainText(t *testing.T) {
	handler := APIHealthHandler("1.0.0", "abc123", "2026-01-01", "production", nil, nil, nil)
	r := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	r.Header.Set("Accept", "text/plain")
	w := httptest.NewRecorder()
	handler(w, r)
	if got := w.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/plain") {
		t.Fatalf("Content-Type = %q, want text/plain", got)
	}
	if !strings.Contains(w.Body.String(), "checks.database: error") || strings.Contains(w.Body.String(), `"ok"`) {
		t.Fatalf("health text did not return flattened health fields: %s", w.Body.String())
	}
}

func TestAPIHealthTextSuffixAlwaysReturnsPlainText(t *testing.T) {
	handler := APIHealthHandler("1.0.0", "abc123", "2026-01-01", "production", nil, nil, nil)
	r := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz.txt", nil)
	w := httptest.NewRecorder()
	handler(w, r)
	if got := w.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/plain") {
		t.Fatalf("Content-Type = %q, want text/plain", got)
	}
	if !strings.Contains(w.Body.String(), "checks.database: error") || strings.Contains(w.Body.String(), `"ok"`) {
		t.Fatalf("health text suffix did not return flattened health fields: %s", w.Body.String())
	}
}

func TestAPIHealthNegotiatesMissingAcceptByClientType(t *testing.T) {
	handler := APIHealthHandler("1.0.0", "abc123", "2026-01-01", "production", nil, nil, nil)
	for _, test := range []struct {
		name        string
		userAgent   string
		contentType string
	}{
		{name: "HTTP tool", userAgent: "curl/8.7.1", contentType: "text/plain"},
		{name: "text browser", userAgent: "Lynx/2.9.0", contentType: "text/plain"},
		{name: "browser", userAgent: "Mozilla/5.0 ExampleBrowser/1.0", contentType: "application/json"},
		{name: "project CLI", userAgent: "caslink-cli/1.2.3", contentType: "application/json"},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
			r.Header.Set("User-Agent", test.userAgent)
			w := httptest.NewRecorder()
			handler(w, r)
			if got := w.Header().Get("Content-Type"); !strings.HasPrefix(got, test.contentType) {
				t.Fatalf("Content-Type = %q, want %q", got, test.contentType)
			}
		})
	}
}

// TestAPIHealthHandlerNilStoreUnhealthy verifies a database failure uses the
// critical health status and service-unavailable response.
func TestAPIHealthHandlerNilStoreUnhealthy(t *testing.T) {
	handler := APIHealthHandler("1.0.0", "abc123", "2026-01-01", "production", nil, nil, nil)

	r := apiHealthRequest("/api/v1/server/healthz")
	w := httptest.NewRecorder()
	handler(w, r)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when the database is unavailable, got %d", w.Code)
	}

	resp := decodeHealthResponse(t, w.Body.Bytes())
	if resp.Status != "unhealthy" {
		t.Errorf("expected status=unhealthy, got %q", resp.Status)
	}
	if resp.Checks.Database != "error" {
		t.Errorf("expected checks.database=error, got %q", resp.Checks.Database)
	}
	if resp.Version != "1.0.0" {
		t.Errorf("expected version=1.0.0, got %q", resp.Version)
	}
}

// TestAPIHealthHandlerHealthyWithStore verifies status flips to healthy and
// checks.database=ok when a real, reachable *store.Store is supplied.
func TestAPIHealthHandlerHealthyWithStore(t *testing.T) {
	st := newSchemaTestStore(t)
	handler := APIHealthHandler("1.0.0", "abc123", "2026-01-01", "production", st, nil, nil)

	r := apiHealthRequest("/api/v1/server/healthz")
	w := httptest.NewRecorder()
	handler(w, r)

	resp := decodeHealthResponse(t, w.Body.Bytes())
	if resp.Status != "healthy" {
		t.Errorf("expected status=healthy, got %q", resp.Status)
	}
	if resp.Checks.Database != "ok" {
		t.Errorf("expected checks.database=ok, got %q", resp.Checks.Database)
	}
}

func TestAPIHealthHandlerReportsLiveRestartRequirements(t *testing.T) {
	st := newSchemaTestStore(t)
	restartReasons := []string{"server.port", "ssl.enabled", "ssl.letsencrypt.email", "unknown.setting", "server.port"}
	getRestartReasons := func() []string { return append([]string(nil), restartReasons...) }
	handler, _ := APIHealthHandlerWithRuntimeStateAndRefresh("1.0.0", "abc123", "2026-01-01", "production", st, nil, nil, false, false, false, nil, nil, nil, getRestartReasons)
	response := httptest.NewRecorder()
	handler(response, apiHealthRequest("/api/v1/server/healthz"))
	if response.Code != http.StatusOK {
		t.Fatalf("restart-required health status = %d, want 200", response.Code)
	}
	health := decodeHealthResponse(t, response.Body.Bytes())
	if health.Status != "restart_required" || !health.PendingRestart {
		t.Fatalf("health status=%q pending_restart=%t, want restart_required/true", health.Status, health.PendingRestart)
	}
	if strings.Join(health.RestartReason, ",") != "server.port,ssl.enabled" {
		t.Fatalf("restart reasons = %v, want [server.port ssl.enabled]", health.RestartReason)
	}

	restartReasons = nil
	response = httptest.NewRecorder()
	handler(response, apiHealthRequest("/api/v1/server/healthz.txt"))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "status: healthy\n") || strings.Contains(response.Body.String(), "pending_restart:") {
		t.Fatalf("cleared restart state was not reflected in text health: status=%d body=%s", response.Code, response.Body.String())
	}

	for _, test := range []struct {
		name            string
		store           *store.Store
		blocklistChecks func() map[string]string
		wantStatus      string
		wantHTTPStatus  int
	}{
		{name: "degraded takes precedence", store: newSchemaTestStore(t), blocklistChecks: func() map[string]string { return map[string]string{"blocklist_test": "degraded"} }, wantStatus: "degraded", wantHTTPStatus: http.StatusOK},
		{name: "unhealthy takes precedence", wantStatus: "unhealthy", wantHTTPStatus: http.StatusServiceUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler, _ := APIHealthHandlerWithRuntimeStateAndRefresh("1.0.0", "abc123", "2026-01-01", "production", test.store, nil, nil, false, false, false, nil, test.blocklistChecks, nil, func() []string { return []string{"server.port"} })
			response := httptest.NewRecorder()
			handler(response, apiHealthRequest("/api/v1/server/healthz"))
			health := decodeHealthResponse(t, response.Body.Bytes())
			if health.Status != test.wantStatus || response.Code != test.wantHTTPStatus || !health.PendingRestart {
				t.Fatalf("status=%q HTTP=%d pending_restart=%t, want %q HTTP=%d pending_restart=true", health.Status, response.Code, health.PendingRestart, test.wantStatus, test.wantHTTPStatus)
			}
		})
	}
}

func TestAPIHealthHandlerReportsDegradedBlocklistChecks(t *testing.T) {
	st := newSchemaTestStore(t)
	getChecks := func() map[string]string { return map[string]string{"blocklist_firehol_level1": "degraded"} }
	handler := APIHealthHandlerWithBlocklists("1.0.0", "abc123", "2026-01-01", "production", st, nil, nil, false, true, true, nil, getChecks)
	w := httptest.NewRecorder()
	handler(w, apiHealthRequest("/api/v1/server/healthz"))
	response := decodeHealthResponse(t, w.Body.Bytes())
	if response.Status != "degraded" {
		t.Fatalf("status = %q, want degraded", response.Status)
	}
	if response.Checks.Blocklists["blocklist_firehol_level1"] != "degraded" {
		t.Fatalf("blocklist health check missing from response: %+v", response.Checks)
	}
}

func TestNormalizeTorHealth(t *testing.T) {
	tests := []struct {
		name                                string
		enabled, running                    bool
		status, hostname, check             string
		wantEnabled, wantRunning            bool
		wantState, wantStatus, wantHostname string
	}{
		{name: "disabled", status: "disabled", wantState: "disabled", wantStatus: "disabled"},
		{name: "starting", enabled: true, status: "starting", check: "ok", wantEnabled: true, wantState: "starting", wantStatus: "starting"},
		{name: "healthy", enabled: true, running: true, status: "healthy", hostname: "abc.onion", check: "ok", wantEnabled: true, wantRunning: true, wantState: "running", wantStatus: "healthy", wantHostname: "abc.onion"},
		{name: "unavailable", enabled: true, status: "unavailable", check: "degraded", wantEnabled: true, wantState: "error", wantStatus: "unavailable"},
		{name: "healthy without address", enabled: true, running: true, status: "healthy", check: "ok", wantEnabled: true, wantRunning: true, wantState: "running", wantStatus: "healthy"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info, check := normalizeTorHealth(tt.enabled, tt.running, tt.status, tt.hostname)
			if info.Enabled != tt.wantEnabled || info.Running != tt.wantRunning || info.State != tt.wantState || info.Status != tt.wantStatus || info.Hostname != tt.wantHostname || check != tt.check {
				t.Fatalf("got info=%+v check=%q", info, check)
			}
			if !info.Enabled && (info.Running || info.Status != "disabled" || info.Hostname != "" || check != "") {
				t.Fatalf("disabled Tor violates health invariants: info=%+v check=%q", info, check)
			}
		})
	}
}

func TestPublicTorHostnameExposure(t *testing.T) {
	for _, tt := range []struct {
		name    string
		exposed bool
		want    string
	}{
		{name: "exposed", exposed: true, want: "abc.onion"},
		{name: "private", exposed: false, want: ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := publicTorHostname("abc.onion", tt.exposed); got != tt.want {
				t.Fatalf("publicTorHostname() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestNormalizeI2PHealth(t *testing.T) {
	tests := []struct {
		name                     string
		configured               bool
		state                    i2psvc.Status
		wantEnabled, wantRunning bool
		wantStatus, wantHostname string
		wantCheck                string
	}{
		{name: "not configured", state: i2psvc.Status{State: i2psvc.StateRunning, Provider: i2psvc.ProviderI2PD, EepsiteAddress: "abc.b32.i2p"}, wantStatus: "disabled"},
		{name: "disabled", configured: true, state: i2psvc.Status{State: i2psvc.StateDisabled}, wantStatus: "disabled"},
		{name: "no provider", configured: true, state: i2psvc.Status{State: i2psvc.StateNoProvider}, wantStatus: "disabled"},
		{name: "starting", configured: true, state: i2psvc.Status{State: i2psvc.StateStarting, Provider: i2psvc.ProviderI2PD}, wantEnabled: true, wantStatus: "starting", wantCheck: "ok"},
		{name: "building", configured: true, state: i2psvc.Status{State: i2psvc.StateBuilding, Provider: i2psvc.ProviderSAM}, wantEnabled: true, wantStatus: "starting", wantCheck: "ok"},
		{name: "running", configured: true, state: i2psvc.Status{State: i2psvc.StateRunning, Provider: i2psvc.ProviderI2PD, EepsiteAddress: "abc.b32.i2p"}, wantEnabled: true, wantRunning: true, wantStatus: "healthy", wantHostname: "abc.b32.i2p", wantCheck: "ok"},
		{name: "unavailable", configured: true, state: i2psvc.Status{State: i2psvc.StateError, Provider: i2psvc.ProviderI2PD, LastError: "/var/lib/private/provider error"}, wantEnabled: true, wantStatus: "unavailable", wantCheck: "degraded"},
		{name: "running without address", configured: true, state: i2psvc.Status{State: i2psvc.StateRunning, Provider: i2psvc.ProviderI2PD}, wantEnabled: true, wantStatus: "unavailable", wantCheck: "degraded"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info, check := normalizeI2PHealth(tt.configured, tt.state)
			if info.Enabled != tt.wantEnabled || info.Running != tt.wantRunning || info.Status != tt.wantStatus || info.Hostname != tt.wantHostname || check != tt.wantCheck {
				t.Fatalf("got info=%+v check=%q", info, check)
			}
			if !info.Enabled && (info.Running || info.Status != "disabled" || info.Hostname != "" || check != "") {
				t.Fatalf("disabled I2P violates health invariants: info=%+v check=%q", info, check)
			}
		})
	}
}

func TestNormalizeI2PHealthExposureAndLifecycle(t *testing.T) {
	noProvider, check := normalizeI2PHealthWithExposure(true, i2psvc.Status{State: i2psvc.StateNoProvider, Provider: i2psvc.ProviderNone}, false)
	if noProvider.State != string(i2psvc.StateNoProvider) || noProvider.Status != "disabled" || noProvider.Enabled || check != "" {
		t.Fatalf("no-provider lifecycle mapping = %+v check=%q", noProvider, check)
	}
	running, check := normalizeI2PHealthWithExposure(true, i2psvc.Status{State: i2psvc.StateRunning, Provider: i2psvc.ProviderSAM, EepsiteAddress: "abc.b32.i2p"}, false)
	if running.Status != "healthy" || !running.Running || running.Hostname != "" || check != "ok" {
		t.Fatalf("unexposed running address mapping = %+v check=%q", running, check)
	}
}

func TestAPIHealthHandlerTorStatusUsesManagerHealthState(t *testing.T) {
	manager := apktor.NewTorManager(context.Background(), 0, nil, "", "")
	handler := APIHealthHandler("1.0.0", "c", "d", "production", nil, func() *apktor.TorManager { return manager }, nil)
	w := httptest.NewRecorder()
	handler(w, apiHealthRequest("/api/v1/server/healthz"))
	resp := decodeHealthResponse(t, w.Body.Bytes())
	if resp.Features.Tor.Status != "disabled" || resp.Features.Tor.Enabled || resp.Checks.Tor != "" {
		t.Fatalf("expected missing provider to be disabled, got feature=%+v check=%q", resp.Features.Tor, resp.Checks.Tor)
	}
}

func TestAPIHealthHandlerOverlayFailureDoesNotLeakProviderDetails(t *testing.T) {
	info, check := normalizeI2PHealth(true, i2psvc.Status{State: i2psvc.StateError, Provider: i2psvc.ProviderI2PD, LastError: "/var/lib/caslink/private-key: provider failure"})
	resp := HealthResponse{Status: "degraded", Features: FeaturesInfo{I2P: info}, Checks: ChecksInfo{I2P: check}}
	body, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"/var/lib", "private-key", "provider failure"} {
		if strings.Contains(string(body), secret) {
			t.Fatalf("health response leaked provider detail %q: %s", secret, body)
		}
	}
}

// TestAPIHealthHandlerCounters verifies getCounters values flow through to
// stats.requests_total / requests_24h / active_connections.
func TestAPIHealthHandlerCounters(t *testing.T) {
	handler := APIHealthHandler("1.0.0", "c", "d", "production", nil, nil, func() (int64, int64, int64) {
		return 100, 20, 3
	})

	r := apiHealthRequest("/api/v1/server/healthz")
	w := httptest.NewRecorder()
	handler(w, r)

	resp := decodeHealthResponse(t, w.Body.Bytes())
	if resp.Stats.RequestsTotal != 100 || resp.Stats.Requests24h != 20 {
		t.Errorf("expected requests_total=100 requests_24h=20, got %+v", resp.Stats)
	}
	if resp.Stats.ActiveConnections != 3 {
		t.Errorf("active_connections = %d, want 3", resp.Stats.ActiveConnections)
	}
}

func TestAPIHealthActiveConnectionsIncludesHealthRequest(t *testing.T) {
	handler := APIHealthHandler("1.0.0", "c", "d", "production", nil, nil, func() (int64, int64, int64) {
		return 0, 0, 0
	})
	w := httptest.NewRecorder()
	handler(w, apiHealthRequest("/api/v1/server/healthz"))
	if got := decodeHealthResponse(t, w.Body.Bytes()).Stats.ActiveConnections; got != 1 {
		t.Fatalf("active_connections = %d, want at least 1", got)
	}
}

func TestAPIHealthReusesSchedulerSnapshotUntilRefresh(t *testing.T) {
	requestCount := int64(100)
	handler := APIHealthHandler("1.0.0", "c", "d", "production", nil, nil, func() (int64, int64, int64) {
		return requestCount, 20, 3
	})
	first := httptest.NewRecorder()
	handler(first, apiHealthRequest("/api/v1/server/healthz"))
	requestCount = 101
	second := httptest.NewRecorder()
	handler(second, apiHealthRequest("/api/v1/server/healthz"))
	if first.Code != second.Code || first.Body.String() != second.Body.String() {
		t.Fatalf("health responses within one refresh window differ:\nfirst: %s\nsecond: %s", first.Body.String(), second.Body.String())
	}
	if !strings.Contains(first.Body.String(), `"requests_total": 100`) {
		t.Fatalf("health snapshot did not retain the first request statistics: %s", first.Body.String())
	}
}

func TestAPIHealthRequestsOnlyReadSchedulerSnapshot(t *testing.T) {
	st := newSchemaTestStore(t)
	handler, refresh := APIHealthHandlerWithDegradedReasonsAndRefresh("1.0.0", "c", "d", "production", st, nil, nil, false, false, false, nil, nil, nil)
	if err := st.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	request := apiHealthRequest("/api/v1/server/healthz")
	response := httptest.NewRecorder()
	handler(response, request)
	if got := decodeHealthResponse(t, response.Body.Bytes()).Checks.Database; got != "ok" {
		t.Fatalf("request changed cached database status to %q after the store closed", got)
	}

	if err := refresh(context.Background()); err != nil {
		t.Fatalf("refresh health snapshot: %v", err)
	}
	response = httptest.NewRecorder()
	handler(response, request)
	if got := decodeHealthResponse(t, response.Body.Bytes()).Checks.Database; got != "error" {
		t.Fatalf("refreshed database status = %q, want error", got)
	}
}

func TestAPIHealthIncludesPerDatabaseGeoIPStatus(t *testing.T) {
	handler := APIHealthHandlerWithBlocklists("1.0.0", "c", "d", "production", nil, nil, nil, false, true, true, nil, nil, func() map[string]string {
		return map[string]string{"geoip_country": "degraded", "geoip_city_ipv4": "ok"}
	})
	request := apiHealthRequest("/api/v1/server/healthz")
	response := httptest.NewRecorder()
	handler(response, request)
	result := decodeHealthResponse(t, response.Body.Bytes())
	if result.Checks.GeoIP["geoip_country"] != "degraded" || result.Checks.GeoIP["geoip_city_ipv4"] != "ok" {
		t.Fatalf("GeoIP health checks were not included: %+v", result.Checks.GeoIP)
	}
}

func TestAPIHealthIncludesSecurityDataStatus(t *testing.T) {
	handler := APIHealthHandlerWithBlocklists("1.0.0", "c", "d", "production", newSchemaTestStore(t), nil, nil, false, true, true, nil, nil,
		func() map[string]string { return map[string]string{"geoip_country": "ok"} },
		func() map[string]string { return map[string]string{"cve_nvd": "degraded", "trivy_db": "error"} })
	response := httptest.NewRecorder()
	handler(response, httptest.NewRequest(http.MethodGet, "/server/healthz", nil))
	result := decodeHealthResponse(t, response.Body.Bytes())
	if result.Checks.SecurityData["cve_nvd"] != "degraded" || result.Checks.SecurityData["trivy_db"] != "error" {
		t.Fatalf("security data checks were not included: %+v", result.Checks.SecurityData)
	}
	if result.Status != "degraded" {
		t.Fatalf("noncritical dataset failures gave status %q", result.Status)
	}
}

func TestHealthJSONUsesCanonicalFieldOrderAndWholeSecondUTC(t *testing.T) {
	response := HealthResponse{
		Project: ProjectInfo{Name: "Caslink"}, Status: "healthy", Version: "1.0.0", GoVersion: "go1.25.0",
		Build: BuildInfo{Commit: "abc1234", Date: "2026-12-15T10:30:00Z"}, Uptime: "2h", Mode: "production",
		Timestamp: time.Date(2026, 12, 15, 10, 30, 1, 500, time.FixedZone("offset", -5*60*60)),
		Cluster:   ClusterInfo{Enabled: false},
		Features:  FeaturesInfo{Tor: TorInfo{State: "disabled", Status: "disabled"}, I2P: I2PInfo{State: "disabled", Status: "disabled", Provider: "none"}, GeoIP: "active"},
		Checks:    ChecksInfo{Database: "ok", Cache: "ok", Disk: "ok", Scheduler: "ok", GeoIP: map[string]string{"geoip_country": "ok"}},
		Stats:     StatsInfo{RequestsTotal: 1},
	}
	encoded, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	body := string(encoded)
	ordered := []string{`"project"`, `"status"`, `"version"`, `"go_version"`, `"build"`, `"uptime"`, `"mode"`, `"timestamp"`, `"cluster"`, `"features"`, `"checks"`, `"database":"ok"`, `"cache":"ok"`, `"disk":"ok"`, `"scheduler":"ok"`, `"geoip_country"`, `"stats"`}
	last := -1
	for _, key := range ordered {
		index := strings.Index(body, key)
		if index <= last {
			t.Fatalf("health JSON key %s is out of canonical order: %s", key, body)
		}
		last = index
	}
	if !strings.Contains(body, `"timestamp":"2026-12-15T15:30:01Z"`) {
		t.Fatalf("timestamp is not whole-second UTC: %s", body)
	}
}

func TestAPIHealthTextEmitsChecksBeforeStatistics(t *testing.T) {
	response := httptest.NewRecorder()
	writeHealthText(response, HealthResponse{
		Project: ProjectInfo{Name: "Caslink"}, Status: "healthy", Version: "1.0.0", GoVersion: "go1.25.0",
		Build: BuildInfo{Commit: "abc1234", Date: "2026-12-15T10:30:00Z"}, Uptime: "2h", Mode: "production",
		Timestamp: time.Date(2026, 12, 15, 10, 30, 1, 0, time.UTC), Cluster: ClusterInfo{Enabled: false},
		Features: FeaturesInfo{Tor: TorInfo{State: "disabled", Status: "disabled"}, I2P: I2PInfo{State: "disabled", Status: "disabled", Provider: "none"}, GeoIP: "active"},
		Checks:   ChecksInfo{Database: "ok", Cache: "ok", Disk: "ok", Scheduler: "ok", GeoIP: map[string]string{"geoip_country": "ok"}},
		Stats:    StatsInfo{RequestsTotal: 1},
	})
	body := response.Body.String()
	if !strings.Contains(body, "checks.geoip_country: ok") || strings.Index(body, "stats.requests_total: 1") <= strings.Index(body, "checks.geoip_country: ok") {
		t.Fatalf("API text does not place all checks before statistics: %s", body)
	}
}

func TestHealthChecksPreserveRegisteredOrderAndDecodeDataChecks(t *testing.T) {
	checks := ChecksInfo{
		Database: "ok", Cache: "ok", Disk: "ok", Scheduler: "ok",
		GeoIP:        map[string]string{"geoip_country": "ok"},
		SecurityData: map[string]string{"data_countries": "degraded"},
		Blocklists:   map[string]string{"blocklist_ads": "ok"},
		Order:        []string{"geoip_country", "blocklist_ads", "data_countries"},
	}
	encoded, err := json.Marshal(checks)
	if err != nil {
		t.Fatal(err)
	}
	body := string(encoded)
	ordered := []string{`"database"`, `"cache"`, `"disk"`, `"scheduler"`, `"geoip_country"`, `"blocklist_ads"`, `"data_countries"`}
	last := -1
	for _, key := range ordered {
		index := strings.Index(body, key)
		if index <= last {
			t.Fatalf("health check key %s is out of registration order: %s", key, body)
		}
		last = index
	}
	var decoded ChecksInfo
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.SecurityData["data_countries"] != "degraded" {
		t.Fatalf("data check was dropped while decoding health checks: %#v", decoded.SecurityData)
	}
	if strings.Join(decoded.Order, ",") != "geoip_country,blocklist_ads,data_countries" {
		t.Fatalf("decoded check order = %v", decoded.Order)
	}
}

func TestHealthDegradedReasonsAppearInEveryFormat(t *testing.T) {
	newAPI := func() http.HandlerFunc {
		return APIHealthHandlerWithDegradedReasons("1.0.0", "c", "d", "production", newSchemaTestStore(t), nil, nil, false, true, true, nil, nil, func() []string {
			return []string{"server_token_invalid", "secrets_unreadable", "config_conflict", "unknown_future_reason", "unknown"}
		})
	}

	jsonResponse := httptest.NewRecorder()
	newAPI().ServeHTTP(jsonResponse, apiHealthRequest("/api/v1/server/healthz"))
	jsonHealth := decodeHealthResponse(t, jsonResponse.Body.Bytes())
	if jsonHealth.Status != "degraded" || strings.Join(jsonHealth.DegradedReasons, ",") != "secrets_unreadable,server_token_invalid" {
		t.Fatalf("JSON degraded health = status %q, reasons %v", jsonHealth.Status, jsonHealth.DegradedReasons)
	}

	plainRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	plainRequest.Header.Set("Accept", "text/plain")
	plainResponse := httptest.NewRecorder()
	newAPI().ServeHTTP(plainResponse, plainRequest)
	plainBody := plainResponse.Body.String()
	statusIndex := strings.Index(plainBody, "status: degraded\n")
	reasonsIndex := strings.Index(plainBody, "degraded_reasons: secrets_unreadable, server_token_invalid\n")
	if statusIndex < 0 || reasonsIndex <= statusIndex {
		t.Fatalf("plain health omitted ordered degraded reasons: %s", plainBody)
	}

	renderer, err := tmpl.New()
	if err != nil {
		t.Fatal(err)
	}
	pages := NewPagesHandler(config.DefaultConfig(), renderer, "1.0.0", "d", "https://example.invalid", nil)
	api := newAPI()
	frontend := HealthFrontendHandler(pages, api, HealthHandler("1.0.0", "c", "d", "production"))
	frontendTextRequest := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	frontendTextRequest.Header.Set("Accept", "text/plain")
	frontendTextResponse := httptest.NewRecorder()
	frontend.ServeHTTP(frontendTextResponse, frontendTextRequest)
	frontendText := frontendTextResponse.Body.String()
	statusIndex = strings.Index(frontendText, "Status:")
	reasonsIndex = strings.Index(frontendText, "degraded_reasons: secrets_unreadable, server_token_invalid")
	if statusIndex < 0 || reasonsIndex <= statusIndex {
		t.Fatalf("frontend plain health omitted ordered degraded reasons: %s", frontendText)
	}

	htmlRequest := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	htmlRequest.Header.Set("Accept", "text/html")
	htmlResponse := httptest.NewRecorder()
	frontend.ServeHTTP(htmlResponse, htmlRequest)
	for _, label := range []string{"Degraded reasons", "Operator token is invalid", "Secrets file is unreadable"} {
		if !strings.Contains(htmlResponse.Body.String(), label) {
			t.Errorf("HTML health omitted %q: %s", label, htmlResponse.Body.String())
		}
	}
}
