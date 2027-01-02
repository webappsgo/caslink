package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/config"
	apktor "github.com/webappsgo/caslink/src/tor"
)

// TestAutodiscoverHandlerNoTor verifies the public discovery response shape.
func TestAutodiscoverHandlerNoTor(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Domains = []string{"example.com"}
	cfg.Server.Update.CLIMinVersion = "1.2.0"
	cfg.Server.Update.AgentMinVersion = "2.3.0"

	handler := AutodiscoverHandler("1.2.3", cfg, nil)

	r := httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil)
	w := httptest.NewRecorder()
	handler(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var body APIResponse
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if !body.OK {
		t.Fatalf("expected ok:true, got %+v", body)
	}

	data, ok := body.Data.(map[string]interface{})
	if !ok {
		t.Fatalf("expected data to be an object, got %T", body.Data)
	}
	api := data["api"].(map[string]interface{})
	if api["current_version"] != cfg.Server.ResolvedAPIVersion() {
		t.Errorf("wrong API version: %v", api["current_version"])
	}
	urls := data["urls"].([]interface{})
	if len(urls) == 0 || urls[0] != "http://example.com" {
		t.Errorf("expected first public origin http://example.com, got %v", urls)
	}
	if data["name"] != "caslink" || data["version"] != "1.2.3" {
		t.Errorf("discovery name/version = (%v,%v)", data["name"], data["version"])
	}
	if len(data["cli_versions"].(map[string]interface{})) != 0 {
		t.Errorf("unexpected CLI releases: %v", data["cli_versions"])
	}
	for _, key := range []string{"onion", "i2p"} {
		if _, exists := data[key]; exists {
			t.Errorf("overlay field %q is present without a published address", key)
		}
	}
	if data["cli_min_version"] != "1.2.0" {
		t.Errorf("CLI minimum version = %v, want verbatim configured value", data["cli_min_version"])
	}
	for _, key := range []string{"agent_versions", "agent_min_version"} {
		if _, exists := data[key]; exists {
			t.Errorf("Agent field %q is present although IDEA.md does not activate PART 33 Agent", key)
		}
	}
	if _, exists := data["config"]; exists {
		t.Error("discovery must not expose configuration schemas or options")
	}
}

// TestAutodiscoverHandlerTorRunning verifies discovery remains minimal when Tor is present.
func TestAutodiscoverHandlerTorRunning(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Domains = []string{"example.com"}

	handler := AutodiscoverHandler("1.2.3", cfg, func() *apktor.TorManager {
		return &apktor.TorManager{}
	})

	r := httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil)
	w := httptest.NewRecorder()
	handler(w, r)

	var body APIResponse
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	data := body.Data.(map[string]interface{})
	if _, exists := data["onion"]; exists {
		t.Errorf("unconfigured Tor address field must be omitted: %v", data["onion"])
	}
}

// TestAutodiscoverHandlerFQDNFallback verifies the handler uses a trusted
// forwarded host when DOMAIN is empty and honors X-Forwarded-Proto.
func TestAutodiscoverHandlerFQDNFallback(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Domains = nil

	handler := AutodiscoverHandler("1.2.3", cfg, nil)

	r := httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil)
	r.Host = "fallback.example.com"
	r.Header.Set("X-Forwarded-Host", "fallback.example.com")
	r.Header.Set("X-Forwarded-Proto", "https")
	r = r.WithContext(config.WithTrustedProxy(r.Context(), true))
	w := httptest.NewRecorder()
	handler(w, r)

	var body APIResponse
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	data := body.Data.(map[string]interface{})
	urls := data["urls"].([]interface{})
	if len(urls) == 0 || urls[0] != "https://fallback.example.com" {
		t.Errorf("expected first origin https://fallback.example.com, got %v", urls)
	}
}

func TestAutodiscoverHandlerPublishesPathlessOrigins(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Domains = []string{"example.com"}
	cfg.Server.BaseURL = "/configured"
	handler := AutodiscoverHandler("1.2.3", cfg, nil)
	r := httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil)
	r.Header.Set("X-Forwarded-Prefix", "/proxy")
	r = r.WithContext(config.WithTrustedProxy(r.Context(), true))
	w := httptest.NewRecorder()
	handler(w, r)
	var body APIResponse
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	data := body.Data.(map[string]interface{})
	urls := data["urls"].([]interface{})
	if len(urls) == 0 || urls[0] != "http://example.com" {
		t.Fatalf("public origins = %v, want pathless origin http://example.com", urls)
	}
}

func TestAutodiscoverHandlerPublishesVerifiedCLIVersions(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Domains = []string{"example.com", "links.example.net"}
	handler := AutodiscoverHandlerWithCLIVersions("2.0.0", cfg, nil, nil, func() map[string]AutodiscoverRelease {
		return map[string]AutodiscoverRelease{"linux-amd64": {Version: "1.2.3", SHA256: "abc"}}
	})
	w := httptest.NewRecorder()
	handler(w, httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil))
	var body APIResponse
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	data := body.Data.(map[string]interface{})
	urls := data["urls"].([]interface{})
	if len(urls) != 2 || urls[0] != "http://example.com" || urls[1] != "http://links.example.net" {
		t.Fatalf("public origins = %v", urls)
	}
	if data["version"] != "2.0.0" || data["name"] != "caslink" {
		t.Fatalf("name/version = %v/%v", data["name"], data["version"])
	}
	if _, ok := data["cli_versions"].(map[string]interface{})["linux-amd64"]; !ok {
		t.Fatalf("CLI versions = %v", data["cli_versions"])
	}
	for _, key := range []string{"cli_min_version"} {
		if _, ok := data[key]; !ok {
			t.Errorf("missing discovery field %q", key)
		}
	}
	for _, key := range []string{"onion", "i2p"} {
		if _, exists := data[key]; exists {
			t.Errorf("overlay field %q is present without a published address", key)
		}
	}
	for _, key := range []string{"agent_versions", "agent_min_version"} {
		if _, exists := data[key]; exists {
			t.Errorf("Agent field %q is present although IDEA.md does not activate PART 33 Agent", key)
		}
	}
}

func TestAutodiscoverIncludesOnlyPublishedOverlayAddresses(t *testing.T) {
	response := AutodiscoverResponse{Name: "caslink"}
	addPublishedOverlayAddresses(&response, "published.onion", "")
	if response.Onion != "published.onion" {
		t.Fatalf("onion = %v, want published address", response.Onion)
	}
	if response.I2P != "" {
		t.Fatal("empty I2P address must be omitted")
	}
}

func TestAutodiscoverHandlerIncludesAgentFieldsWhenComponentEnabled(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Update.AgentMinVersion = "2.3.0"
	handler := AutodiscoverHandlerWithComponents("1.2.3", cfg, nil, nil, nil, true, func() map[string]AutodiscoverRelease {
		return map[string]AutodiscoverRelease{"linux-amd64": {Version: "2.3.1", SHA256: "abc"}}
	})
	w := httptest.NewRecorder()
	handler(w, httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil))
	var body APIResponse
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	data, ok := body.Data.(map[string]interface{})
	if !ok {
		t.Fatalf("discovery data = %T, want object", body.Data)
	}
	if data["agent_min_version"] != "2.3.0" {
		t.Errorf("Agent minimum version = %v, want configured value", data["agent_min_version"])
	}
	agentVersions, ok := data["agent_versions"].(map[string]interface{})
	if !ok {
		t.Fatalf("Agent versions = %T, want object", data["agent_versions"])
	}
	if _, ok := agentVersions["linux-amd64"]; !ok {
		t.Errorf("Agent versions = %v, want linux-amd64 release", agentVersions)
	}
}

func TestAutodiscoverOverlayOmitsClearnetOrigins(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Domains = []string{"example.com"}
	handler := AutodiscoverHandlerWithCLIVersions("1.2.3", cfg, nil, nil, func() map[string]AutodiscoverRelease {
		return map[string]AutodiscoverRelease{"linux-amd64": {Version: "1.2.3", SHA256: "abc"}}
	})
	r := httptest.NewRequest(http.MethodGet, "http://caslinkhidden.onion/api/autodiscover", nil)
	r.Host = "caslinkhidden.onion"
	r = r.WithContext(config.WithOverlayHost(r.Context(), "caslinkhidden.onion"))
	w := httptest.NewRecorder()
	handler(w, r)
	var body APIResponse
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	data := body.Data.(map[string]interface{})
	if urls := data["urls"].([]interface{}); len(urls) != 0 {
		t.Fatalf("overlay discovery leaked clearnet origins: %v", urls)
	}
	if versions := data["cli_versions"].(map[string]interface{}); len(versions) == 0 {
		t.Fatal("overlay discovery omitted the required CLI version catalog")
	}
}

// TestAutodiscoverHandlerNeverExposesAdminPath ensures the response never
// leaks the admin path, tokens, or internal fields per the handler's own
// security comment and AI.md PART 14.
func TestAutodiscoverHandlerNeverExposesAdminPath(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.AdminPath = "super-secret-admin"

	handler := AutodiscoverHandler("1.2.3", cfg, nil)

	r := httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil)
	w := httptest.NewRecorder()
	handler(w, r)

	if body := w.Body.String(); strings.Contains(body, "super-secret-admin") {
		t.Errorf("response leaked admin path: %s", body)
	}
}
