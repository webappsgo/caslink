package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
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
	if !strings.Contains(body, `data-state="idle"`) || !strings.Contains(body, "État de la recherche: Inactif") || !strings.Contains(body, `class="btn btn-secondary btn-sm" href="/server/admin/network/tor">Actualiser</a>`) || strings.Contains(body, `http-equiv="refresh"`) {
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
		"enabled=false", "use_network=true", "allow_user_preference=false",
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
		t.Fatal("Tor bandwidth warning card is missing its stable visibility structure")
	}
	if !reflect.DeepEqual(h.cfg.Server.Tor, original) {
		t.Fatal("validation changed the saved Tor configuration")
	}
}

func TestTorAdminPageAndAPIExposeOnlyEditableSettings(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/network/tor", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.ConfigTorPage(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `name="enabled"`) || !strings.Contains(response.Body.String(), `name="use_network"`) || !strings.Contains(response.Body.String(), `name="allow_user_preference"`) {
		t.Fatalf("Tor settings form is missing editable switches: status=%d body=%s", response.Code, response.Body.String())
	}
	for _, forbidden := range []string{`name="expose"`, `name="binary"`, `name="startup_timeout"`, `name="max_circuits"`} {
		if strings.Contains(response.Body.String(), forbidden) {
			t.Errorf("Tor settings form exposes configuration-only or fixed setting %s", forbidden)
		}
	}

	api := httptest.NewRecorder()
	h.APIConfigNetworkTor(api, httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/network/tor", nil))
	var payload struct {
		Data struct {
			Config map[string]json.RawMessage `json:"config"`
		} `json:"data"`
	}
	if err := json.Unmarshal(api.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode Tor API response: %v", err)
	}
	if api.Code != http.StatusOK || len(payload.Data.Config) != 3 {
		t.Fatalf("Tor API config does not contain exactly the editable settings: status=%d config=%v body=%s", api.Code, payload.Data.Config, api.Body.String())
	}
	for name, want := range map[string]bool{"enabled": true, "use_network": false, "allow_user_preference": true} {
		var got bool
		if err := json.Unmarshal(payload.Data.Config[name], &got); err != nil || got != want {
			t.Errorf("Tor API config %s = %t, err=%v; want %t", name, got, err, want)
		}
	}
}

func TestTorSettingsSavePersistsCanonicalEnablementKeys(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	h.configDir = t.TempDir()
	cookie := seedAdminSession(t, h, auth)
	request := httptest.NewRequest(http.MethodPost, "/server/admin/network/tor", strings.NewReader("enabled=false&use_network=true&allow_user_preference=false"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.TorSettingsSave(response, request)
	if response.Code != http.StatusOK || h.cfg.Server.Tor.Enabled || !h.cfg.Server.Tor.UseNetwork || h.cfg.Server.Tor.AllowUserPreference {
		t.Fatalf("Tor settings save status=%d config=%+v body=%s", response.Code, h.cfg.Server.Tor, response.Body.String())
	}
	data, err := os.ReadFile(h.configDir + "/server.yml")
	if err != nil {
		t.Fatalf("read saved config: %v", err)
	}
	text := string(data)
	if !strings.Contains(text, "tor:") || !strings.Contains(text, "enabled: false") || !strings.Contains(text, "use_network: true") || !strings.Contains(text, "allow_user_preference: false") || strings.Contains(text, "server:\n  tor:") {
		t.Fatalf("Tor settings were not persisted under canonical top-level keys: %s", text)
	}
}

func TestTorAPIRejectsInvalidEnablementBooleanByField(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	for _, action := range []struct {
		name    string
		handler http.HandlerFunc
	}{
		{name: "validate", handler: h.APIConfigNetworkTorValidate},
		{name: "save", handler: h.APIConfigNetworkTorSave},
	} {
		t.Run(action.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			action.handler(response, httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/network/tor", strings.NewReader(`{"enabled":"maybe"}`)))
			var payload struct {
				Data struct {
					Valid  bool `json:"valid"`
					Errors []struct {
						Field string `json:"field"`
					} `json:"errors"`
				} `json:"data"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
				t.Fatalf("decode invalid boolean response: %v body=%s", err, response.Body.String())
			}
			if response.Code != http.StatusUnprocessableEntity || payload.Data.Valid || len(payload.Data.Errors) != 1 || payload.Data.Errors[0].Field != "enabled" {
				t.Fatalf("invalid boolean response=%d body=%s", response.Code, response.Body.String())
			}
		})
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
