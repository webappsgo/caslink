package handler

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

func TestMCPHelpAPIUsesResolvedURLsAndLiveReadOperations(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Domains = []string{"mcp.example.com"}
	cfg.Server.BaseURL = "/caslink"
	cfg.Server.Pages.Help.MCP = "# Project tools\n\nUse the URL search tool."
	routes := chi.NewRouter()
	routes.Get("/api/v1/urls", func(http.ResponseWriter, *http.Request) {})
	routes.Post("/api/v1/urls", func(http.ResponseWriter, *http.Request) {})
	routes.Get("/api/v1/server/admin/settings", func(http.ResponseWriter, *http.Request) {})
	h := NewMCPHelpHandler(cfg, nil, routes)
	r := httptest.NewRequest(http.MethodGet, "/api/v1/server/help/mcp", nil)
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Host", "mcp.example.com")
	r.Host = "internal.example.com"
	r = r.WithContext(config.WithTrustedProxy(r.Context(), true))
	w := httptest.NewRecorder()
	h.API(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("API status = %d, want %d: %s", w.Code, http.StatusOK, w.Body.String())
	}
	var body struct {
		OK   bool `json:"ok"`
		Data struct {
			URL     string              `json:"url"`
			Aliases []string            `json:"aliases"`
			Tools   []map[string]string `json:"tools"`
			Project string              `json:"project"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if !body.OK || body.Data.URL != "https://mcp.example.com/caslink/api/v1/server/mcp" {
		t.Fatalf("unexpected MCP response: %+v", body)
	}
	if len(body.Data.Aliases) != 2 || body.Data.Aliases[0] != "https://mcp.example.com/caslink/api/mcp" {
		t.Fatalf("aliases = %#v", body.Data.Aliases)
	}
	if len(body.Data.Tools) != 2 || !strings.Contains(body.Data.Project, "Project tools") {
		t.Fatalf("tools/project missing or include disallowed routes: %+v", body.Data)
	}
	for _, tool := range body.Data.Tools {
		if tool["name"] == "" || strings.Contains(tool["name"], "Post") {
			t.Errorf("non-read operation was exposed as an MCP tool: %+v", tool)
		}
	}
}

func TestMCPHelpPageRendersLocalizedShellAndFallbackContent(t *testing.T) {
	renderer, err := tmpl.New()
	if err != nil {
		t.Fatal(err)
	}
	for name, cfg := range map[string]*config.ServerConfig{"defaults": config.DefaultConfig(), "configured": config.DefaultConfig()} {
		t.Run(name, func(t *testing.T) {
			routes := chi.NewRouter()
			routes.Get("/api/v1/healthz", func(http.ResponseWriter, *http.Request) {})
			h := NewMCPHelpHandler(cfg, renderer, routes)
			r := httptest.NewRequest(http.MethodGet, "/server/help/mcp", nil)
			r.Host = "help.example.test"
			r.TLS = &tls.ConnectionState{}
			w := httptest.NewRecorder()
			h.Page(w, r)
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "<h1") || !strings.Contains(w.Body.String(), "What this is") {
				t.Fatalf("MCP help page status/content invalid: %d %s", w.Code, w.Body.String())
			}
		})
	}
}
