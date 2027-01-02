package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/config"
)

func TestRuntimeCSSHandlerServesConfigHashedStylesheet(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Branding.PrimaryColor = "#bd93f9"
	cfg.Server.Notifications.WebUI.Duration = 4
	handler := runtimeCSSHandler(cfg)

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/static/css/runtime.css", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), "text/css") {
		t.Fatalf("runtime CSS response = %d %q", response.Code, response.Header().Get("Content-Type"))
	}
	etag := response.Header().Get("ETag")
	if etag == "" || !strings.Contains(response.Body.String(), "--color-primary:") || !strings.Contains(response.Body.String(), "--toast-duration: 4s") {
		t.Fatalf("runtime CSS missing ETag or configured tokens: headers=%v body=%s", response.Header(), response.Body.String())
	}
	conditional := httptest.NewRequest(http.MethodGet, "/static/css/runtime.css", nil)
	conditional.Header.Set("If-None-Match", etag)
	notModified := httptest.NewRecorder()
	handler.ServeHTTP(notModified, conditional)
	if notModified.Code != http.StatusNotModified || notModified.Body.Len() != 0 {
		t.Fatalf("conditional response = %d with %d bytes", notModified.Code, notModified.Body.Len())
	}
}

func TestRuntimeCSSHandlerOmitsDefaultStylesheet(t *testing.T) {
	response := httptest.NewRecorder()
	runtimeCSSHandler(config.DefaultConfig()).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/static/css/runtime.css", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("default runtime CSS status = %d, want 404", response.Code)
	}
}
