package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/config"
)

func TestAPIServerRateLimitsGetAndPatch(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	h := &AdminHandler{cfg: cfg, configDir: dir}
	updated := config.RateLimitConfig{}
	h.updateRateLimit = func(policy config.RateLimitConfig) { updated = policy }

	get := httptest.NewRecorder()
	h.APIServerRateLimits(get, httptest.NewRequest(http.MethodGet, "/", nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"global_burst": 240`) {
		t.Fatalf("GET status=%d body=%s", get.Code, get.Body.String())
	}

	input := rateLimitAPIFromConfig(cfg.Server.RateLimit)
	input.Read.Requests = 201
	body, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	patch := httptest.NewRecorder()
	h.APIServerRateLimits(patch, httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(string(body))))
	if patch.Code != http.StatusOK || cfg.Server.RateLimit.Read.Requests != 201 || updated.Read.Requests != 201 {
		t.Fatalf("PATCH status=%d body=%s applied=%d callback=%d", patch.Code, patch.Body.String(), cfg.Server.RateLimit.Read.Requests, updated.Read.Requests)
	}
	persisted, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil || !strings.Contains(string(persisted), "requests: 201") {
		t.Fatalf("settings were not persisted atomically: err=%v body=%s", err, persisted)
	}
}

func TestAPIServerRateLimitsRejectInvalidAndUnknownFields(t *testing.T) {
	for _, test := range []struct {
		name string
		body string
	}{
		{name: "invalid json", body: `{"read":`},
		{name: "unknown field", body: `{"unexpected":1}`},
		{name: "null field", body: `{"read":null}`},
		{name: "out of range", body: `{"read":{"requests":1000001,"window":60}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			h := &AdminHandler{cfg: cfg, configDir: t.TempDir()}
			w := httptest.NewRecorder()
			h.APIServerRateLimits(w, httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(test.body)))
			if w.Code != http.StatusBadRequest && w.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
			if cfg.Server.RateLimit.Read.Requests != config.DefaultConfig().Server.RateLimit.Read.Requests {
				t.Fatal("invalid update mutated in-memory configuration")
			}
		})
	}
}
