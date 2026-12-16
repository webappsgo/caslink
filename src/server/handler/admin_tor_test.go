package handler

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
)

func TestValidateTorConfig(t *testing.T) {
	valid := config.TorConfig{
		StartupTimeout: 60, MaxCircuits: 32, CircuitTimeout: 60, BootstrapTimeout: 180,
		SafeLogging: true, MaxStreamsPerCircuit: 100, BandwidthRate: "1 MB", BandwidthBurst: "2 MB",
		MaxMonthlyBandwidth: "100 GB", NumIntroPoints: 3, VirtualPort: 80,
	}
	if issues := ValidateTorConfig(valid); len(issues) != 0 {
		t.Fatalf("valid Tor config issues: %v", issues)
	}
	invalid := valid
	invalid.MaxCircuits = 129
	invalid.CircuitTimeout = 9
	invalid.BandwidthBurst = "500 KB"
	invalid.MaxMonthlyBandwidth = "forever"
	if issues := ValidateTorConfig(invalid); len(issues) != 4 {
		t.Fatalf("invalid Tor config issues = %v, want max circuits, circuit timeout, burst, and monthly cap", issues)
	}
}

func TestTorVanityPageLocalizesStateAndKeepsMachineState(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/network/tor", nil)
	request.Header.Set("Accept-Language", "fr")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.ConfigTorPage)).ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("Tor page status = %d; body: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	if !strings.Contains(body, `data-state="idle"`) || !strings.Contains(body, "État de la recherche: Inactif") {
		t.Fatalf("Tor vanity state should keep its machine value and render a translated label: %s", body)
	}
	if strings.Contains(body, "État de la recherche: idle") {
		t.Fatal("Tor vanity state rendered its raw machine value as visible text")
	}
}

func TestTorBandwidthWarningCardHasStableVisibilityWrapper(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	for _, test := range []struct {
		name    string
		warning string
		hidden  bool
	}{
		{name: "warning hidden", hidden: true},
		{name: "warning visible", warning: "Monthly Tor bandwidth is near its limit.", hidden: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/server/admin/network/tor", nil)
			request.AddCookie(cookie)
			response := httptest.NewRecorder()
			i18n.LanguageMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				admin := h.getAdminFromSession(r)
				data := h.adminTemplateData(r, admin, "Tor", "/network/tor")
				page := torAdminPage{adminPageData: data, BandwidthWarning: test.warning}
				h.renderer.Render(w, "template/admin/network_tor.tmpl", page)
			})).ServeHTTP(response, request)
			body := response.Body.String()
			card := `data-tor-bandwidth-warning-card`
			if test.hidden {
				card += ` hidden`
			}
			if response.Code != http.StatusOK || !strings.Contains(body, card) || !strings.Contains(body, `aria-labelledby="tor-bandwidth-warning-title"`) || !strings.Contains(body, `data-tor-bandwidth-warning`) {
				t.Fatalf("Tor warning wrapper missing or has incorrect visibility: status=%d body=%s", response.Code, body)
			}
			if test.warning != "" && !strings.Contains(body, test.warning) {
				t.Fatalf("visible Tor warning text missing: %s", body)
			}
		})
	}
}

func TestTorSettingsValidationDoesNotSave(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	original := h.cfg.Server.Tor
	form := strings.Join([]string{
		"expose=false", "binary=", "contact_email=", "startup_timeout=60", "use_network=true",
		"allow_user_preference=false", "max_circuits=32", "circuit_timeout=60", "bootstrap_timeout=180",
		"safe_logging=true", "max_streams_per_circuit=100", "close_circuit_on_stream_limit=false",
		"bandwidth_rate=1+MB", "bandwidth_burst=2+MB", "max_monthly_bandwidth=100+GB",
		"num_intro_points=3", "virtual_port=80",
	}, "&")
	request := httptest.NewRequest(http.MethodPost, "/server/admin/network/tor/validate", strings.NewReader(form))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.TorSettingsValidatePageAction(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("validation POST status = %d; body: %s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "Tor settings are valid.") || !strings.Contains(response.Body.String(), `aria-labelledby="tor-notice-title"`) {
		t.Fatal("validation success message is missing")
	}
	if !strings.Contains(response.Body.String(), `data-tor-bandwidth-warning-card`) || !strings.Contains(response.Body.String(), `data-tor-bandwidth-warning`) {
		t.Fatal("Tor bandwidth warning card is missing the stable polling structure")
	}
	if !reflect.DeepEqual(h.cfg.Server.Tor, original) {
		t.Fatal("validation changed the saved Tor configuration")
	}
}

func TestTorRegenerationRequiresTypedConfirmation(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	for _, test := range []struct {
		confirm string
		message string
	}{
		{confirm: "yes", message: "Confirm address replacement before continuing."},
		{confirm: "REGENERATE", message: "Tor manager is unavailable."},
	} {
		request := httptest.NewRequest(http.MethodPost, "/server/admin/network/tor/regenerate", strings.NewReader("confirm="+test.confirm))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(cookie)
		response := httptest.NewRecorder()
		h.TorRegeneratePageAction(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), test.message) {
			t.Fatalf("confirm=%q response=%d body=%s", test.confirm, response.Code, response.Body.String())
		}
	}
}
