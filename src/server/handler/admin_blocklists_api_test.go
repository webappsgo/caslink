package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
)

func TestAPIBlocklistSourceDeletePersistsAndRemovesConfiguration(t *testing.T) {
	dir := blocklistHandlerTestDir(t)
	enabled := true
	cfg := config.DefaultConfig()
	cfg.Server.Security.Blocklists.ExtraSources = []config.BlocklistExtraSource{{ID: "test_list", Type: "ip", URL: "https://example.org/list.txt", Format: "plain", Enabled: &enabled}}
	manager, err := service.NewBlocklistManager(dir, cfg.Server.Security.Blocklists)
	if err != nil {
		t.Fatal(err)
	}
	h := &AdminHandler{cfg: cfg, configDir: dir, blocklists: manager}
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/server/admin/network/blocklists/sources/test_list", nil)
	req = req.WithContext(context.WithValue(req.Context(), BearerContextKey, &service.TokenRecord{OwnerID: 4}))
	patchID := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/network/blocklists/sources/test_list", strings.NewReader(`{"id":"renamed"}`))
	patchID = patchID.WithContext(context.WithValue(patchID.Context(), BearerContextKey, &service.TokenRecord{OwnerID: 4}))
	patchID = withBlocklistRouteParam(patchID, "id", "test_list")
	patchResponse := httptest.NewRecorder()
	h.APIBlocklistSource(patchResponse, patchID)
	if patchResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("PATCH id status = %d, body = %s; want 422", patchResponse.Code, patchResponse.Body.String())
	}
	nullIDPatch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/network/blocklists/sources/test_list", strings.NewReader(`{"id":null}`))
	nullIDPatch = nullIDPatch.WithContext(context.WithValue(nullIDPatch.Context(), BearerContextKey, &service.TokenRecord{OwnerID: 4}))
	nullIDPatch = withBlocklistRouteParam(nullIDPatch, "id", "test_list")
	nullIDResponse := httptest.NewRecorder()
	h.APIBlocklistSource(nullIDResponse, nullIDPatch)
	if nullIDResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("PATCH null id status = %d, body = %s; want 422", nullIDResponse.Code, nullIDResponse.Body.String())
	}
	req = withBlocklistRouteParam(req, "id", "test_list")
	response := httptest.NewRecorder()
	h.APIBlocklistSource(response, req)
	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	if len(cfg.Server.Security.Blocklists.ExtraSources) != 0 || len(manager.Stats()) != 1 {
		t.Fatalf("source remained configured: config=%+v stats=%+v", cfg.Server.Security.Blocklists.ExtraSources, manager.Stats())
	}
	data, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) == "" || !containsBlocklistYAML(data, "extra_sources: []") {
		t.Fatalf("persisted configuration does not clear sources: %s", data)
	}
}

func TestAPIBlocklistSourceValidationErrorIsLocalized(t *testing.T) {
	h := &AdminHandler{cfg: config.DefaultConfig(), configDir: blocklistHandlerTestDir(t)}
	body := strings.NewReader(`{"id":"private_feed","type":"ip","url":"https://127.0.0.1/feed.txt"}`)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/network/blocklists/sources?lang=fr", body)
	request = request.WithContext(context.WithValue(request.Context(), BearerContextKey, &service.TokenRecord{OwnerID: 4}))
	handler := i18n.LanguageMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.APIBlocklistSource(w, r)
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	want := i18n.T("fr", "admin.blocklists_page.invalid_source")
	if !strings.Contains(response.Body.String(), want) {
		t.Fatalf("French blocklist validation message %q missing: %s", want, response.Body.String())
	}
}

func TestAPIBlocklistSourceRejectsPrivateURLAndUnknownFields(t *testing.T) {
	h := &AdminHandler{cfg: config.DefaultConfig(), configDir: blocklistHandlerTestDir(t)}
	for _, body := range []string{
		`{"id":"private_feed","type":"ip","url":"https://127.0.0.1/feed.txt"}`,
		`{"id":"feed","type":"ip","url":"https://example.org/feed.txt","unexpected":true}`,
		`{"name":"feed","type":"ip","url":"https://example.org/feed.txt"}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/network/blocklists/sources", strings.NewReader(body))
		req = req.WithContext(context.WithValue(req.Context(), BearerContextKey, &service.TokenRecord{OwnerID: 4}))
		response := httptest.NewRecorder()
		h.APIBlocklistSource(response, req)
		if response.Code != http.StatusBadRequest {
			t.Errorf("body %s: status = %d, want 400; response=%s", body, response.Code, response.Body.String())
		}
	}
	if len(h.cfg.Server.Security.Blocklists.ExtraSources) != 0 {
		t.Fatalf("invalid feed was persisted: %+v", h.cfg.Server.Security.Blocklists.ExtraSources)
	}
}

func TestBlocklistSourceResponseUsesCanonicalIDField(t *testing.T) {
	response := blocklistSourceResponse(config.BlocklistExtraSource{ID: "feed", Type: "ip", URL: "https://example.org/feed.txt", Format: "plain"})
	if response["id"] != "feed" {
		t.Fatalf("response id = %v, want feed", response["id"])
	}
	if _, hasName := response["name"]; hasName {
		t.Fatalf("response still exposes legacy name field: %#v", response)
	}
}

func blocklistHandlerTestDir(t *testing.T) string {
	t.Helper()
	buildInfo, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("cannot determine module path for the project-scoped test directory")
	}
	parts := strings.Split(buildInfo.Main.Path, "/")
	if len(parts) < 2 {
		t.Fatalf("unexpected module path %q", buildInfo.Main.Path)
	}
	parent := filepath.Join(os.TempDir(), parts[len(parts)-2])
	if err := os.MkdirAll(parent, 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(parent, "caslink-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func withBlocklistRouteParam(r *http.Request, key, value string) *http.Request {
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add(key, value)
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
}

func containsBlocklistYAML(data []byte, want string) bool {
	return strings.Contains(string(data), want)
}
