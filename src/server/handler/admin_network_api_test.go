package handler

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/config"
)

func TestAPIAdminNetworkReadsAndPersistsSettings(t *testing.T) {
	configDir := t.TempDir()
	cfg := config.DefaultConfig()
	h := &AdminHandler{cfg: cfg, configDir: configDir, store: newSchemaTestStore(t)}

	get := httptest.NewRecorder()
	h.APIAdminNetwork(get, httptest.NewRequest(http.MethodGet, "/", nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"listeners"`) || !strings.Contains(get.Body.String(), `"trusted_proxies"`) {
		t.Fatalf("GET status=%d body=%s", get.Code, get.Body.String())
	}

	patch := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"address":"127.0.0.1","port":"8080","trusted_proxies":{"additional":["192.0.2.9/24"],"client_ip_header":"X-Client-IP"}}`))
	h.APIAdminNetworkUpdate(patch, request)
	if patch.Code != http.StatusOK || !strings.Contains(patch.Body.String(), `"restart_required": true`) {
		t.Fatalf("PATCH status=%d body=%s", patch.Code, patch.Body.String())
	}
	data, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil || !strings.Contains(string(data), "address: 127.0.0.1") || !strings.Contains(string(data), "trusted:") || !strings.Contains(string(data), "192.0.2.0/24") || !strings.Contains(string(data), "ip_header: X-Client-Ip") {
		t.Fatalf("network settings were not persisted: err=%v body=%s", err, data)
	}
}

func TestAPIAdminNetworkUpdateRejectsInvalidAndTrailingJSON(t *testing.T) {
	for _, body := range []string{
		`{"server.port":"not-a-port"}`,
		`{"server.port":"0"}`,
		`{"trusted_proxies":null}`,
		`{"trusted_proxies":{"additional":["proxy.example.org"]}}`,
		`{"trusted_proxies":{"client_ip_header":""}}`,
		`{"server.address":"127.0.0.1"} {}`,
		`{"unknown":"value"}`,
	} {
		t.Run(body, func(t *testing.T) {
			h := &AdminHandler{cfg: config.DefaultConfig(), configDir: t.TempDir(), store: newSchemaTestStore(t)}
			response := httptest.NewRecorder()
			h.APIAdminNetworkUpdate(response, httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(body)))
			if response.Code != http.StatusBadRequest && response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
}

func TestAPIAdminNetworkTrustedProxyChangeAppliesWithoutRestart(t *testing.T) {
	cfg := config.DefaultConfig()
	h := &AdminHandler{cfg: cfg, configDir: t.TempDir(), store: newSchemaTestStore(t)}
	var applied []string
	var appliedHeader string
	h.updateTrustedProxies = func(proxies config.TrustedProxiesConfig) {
		applied = append([]string(nil), proxies.Additional...)
		appliedHeader = proxies.ClientIPHeader
	}
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"trusted_proxies":{"additional":["192.0.2.0/24"],"client_ip_header":"X-Client-IP"}}`))
	h.APIAdminNetworkUpdate(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"restart_required": false`) {
		t.Fatalf("PATCH status=%d body=%s", response.Code, response.Body.String())
	}
	if len(applied) != 1 || applied[0] != "192.0.2.0/24" || cfg.Server.TrustedProxies.Additional[0] != applied[0] || appliedHeader != "X-Client-Ip" || cfg.Server.TrustedProxies.ClientIPHeader != appliedHeader {
		t.Fatalf("trusted proxies were not applied live: callback=%v config=%v", applied, cfg.Server.TrustedProxies.Additional)
	}
}

func TestAPIAdminNetworkInvalidProxyNamesArrayIndex(t *testing.T) {
	h := &AdminHandler{cfg: config.DefaultConfig(), configDir: t.TempDir(), store: newSchemaTestStore(t)}
	response := httptest.NewRecorder()
	body := `{"trusted_proxies":{"additional":["192.0.2.1","invalid"]}}`
	h.APIAdminNetworkUpdate(response, httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(body)))
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "additional[1]") {
		t.Fatalf("invalid proxy response status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAPIAdminNetworkOmittedProxyFieldRemainsUnchanged(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.TrustedProxies.Additional = []string{"192.0.2.0/24"}
	cfg.Server.TrustedProxies.ClientIPHeader = "X-Forwarded-For"
	h := &AdminHandler{cfg: cfg, configDir: t.TempDir(), store: newSchemaTestStore(t)}
	response := httptest.NewRecorder()
	body := `{"trusted_proxies":{"client_ip_header":"X-Real-IP"}}`
	h.APIAdminNetworkUpdate(response, httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(body)))
	if response.Code != http.StatusOK {
		t.Fatalf("PATCH status=%d body=%s", response.Code, response.Body.String())
	}
	if len(cfg.Server.TrustedProxies.Additional) != 1 || cfg.Server.TrustedProxies.Additional[0] != "192.0.2.0/24" || cfg.Server.TrustedProxies.ClientIPHeader != "X-Real-Ip" {
		t.Fatalf("omitted proxy list was changed: %+v", cfg.Server.TrustedProxies)
	}
}
