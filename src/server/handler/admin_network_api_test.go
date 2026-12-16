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
	request := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"server.address":"127.0.0.1","server.port":"8080","server.trusted_proxies":["192.0.2.0/24"]}`))
	h.APIAdminNetworkUpdate(patch, request)
	if patch.Code != http.StatusOK || !strings.Contains(patch.Body.String(), `"restart_required": true`) {
		t.Fatalf("PATCH status=%d body=%s", patch.Code, patch.Body.String())
	}
	data, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil || !strings.Contains(string(data), "address: 127.0.0.1") || !strings.Contains(string(data), "additional:") || !strings.Contains(string(data), "192.0.2.0/24") {
		t.Fatalf("network settings were not persisted: err=%v body=%s", err, data)
	}
}

func TestAPIAdminNetworkUpdateRejectsInvalidAndTrailingJSON(t *testing.T) {
	for _, body := range []string{
		`{"server.port":"not-a-port"}`,
		`{"server.port":"0"}`,
		`{"server.trusted_proxies":null}`,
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
	h.updateTrustedProxies = func(proxies []string) { applied = append([]string(nil), proxies...) }
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"server.trusted_proxies":["192.0.2.0/24"]}`))
	h.APIAdminNetworkUpdate(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"restart_required": false`) {
		t.Fatalf("PATCH status=%d body=%s", response.Code, response.Body.String())
	}
	if len(applied) != 1 || applied[0] != "192.0.2.0/24" || cfg.Server.TrustedProxies.Additional[0] != applied[0] {
		t.Fatalf("trusted proxies were not applied live: callback=%v config=%v", applied, cfg.Server.TrustedProxies.Additional)
	}
}
