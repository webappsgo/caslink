package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestAPIAdminLogExportReturnsNewestMatchesInTimeOrder(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	h.cfg.Paths.Log = t.TempDir()
	lines := []string{
		"{\"time\":\"2025-01-01T00:00:04Z\",\"msg\":\"fourth\"}",
		"{\"time\":\"2025-01-01T00:00:01Z\",\"msg\":\"first\"}",
		"{\"time\":\"2025-01-01T00:00:03Z\",\"msg\":\"third\"}",
		"{\"time\":\"2025-01-01T00:00:02Z\",\"msg\":\"second\"}",
	}
	logPath := filepath.Join(h.cfg.Paths.Log, "server.log")
	if err := os.WriteFile(logPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write test log: %v", err)
	}

	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/logs/server/export?limit=2", nil)
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("type", "server")
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	response := httptest.NewRecorder()
	h.APIAdminLogExport(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("export status/body=%d %s", response.Code, response.Body.String())
	}
	if got := response.Header().Get("X-Export-Truncated"); got != "true" {
		t.Fatalf("X-Export-Truncated = %q, want true", got)
	}
	want := lines[2] + "\n" + lines[0] + "\n"
	if response.Body.String() != want {
		t.Fatalf("export body = %q, want newest two entries in time order %q", response.Body.String(), want)
	}
	_, _, _, details := readAuditEventForTest(t, st, "log.exported")
	if !strings.Contains(details, "limit=2") || !strings.Contains(details, "entries=2") {
		t.Fatalf("log.exported details = %q, want selected entry count and limit", details)
	}
}

func TestAPIAdminLogExportOmitsTruncationHeaderWhenWithinLimit(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	h.cfg.Paths.Log = t.TempDir()
	lines := []string{
		"{\"time\":\"2025-01-01T00:00:01Z\",\"msg\":\"first\"}",
		"{\"time\":\"2025-01-01T00:00:02Z\",\"msg\":\"second\"}",
	}
	if err := os.WriteFile(filepath.Join(h.cfg.Paths.Log, "server.log"), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write test log: %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/logs/server/export?limit=2", nil)
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("type", "server")
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	response := httptest.NewRecorder()
	h.APIAdminLogExport(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("export status/body=%d %s", response.Code, response.Body.String())
	}
	if got := response.Header().Get("X-Export-Truncated"); got != "" {
		t.Fatalf("X-Export-Truncated = %q, want no truncation header", got)
	}
	if response.Body.String() != strings.Join(lines, "\n")+"\n" {
		t.Fatalf("export body = %q, want %q", response.Body.String(), strings.Join(lines, "\n")+"\n")
	}
}

func TestRenderJSONLogExportSanitizesEntries(t *testing.T) {
	line := `{"time":"2025-01-01T00:00:00Z","message":"connect to 10.0.0.8 at https://example.test/path?token=private-token and /etc/passwd"}`
	encoded, err := renderExportLine(line, line, "server", "json", true)
	if err != nil {
		t.Fatalf("render JSON export: %v", err)
	}
	for _, secret := range []string{"10.0.0.8", "/etc/passwd", "private-token"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("JSON export exposed %q: %s", secret, encoded)
		}
	}
	var result map[string]any
	if err := json.Unmarshal(encoded, &result); err != nil {
		t.Fatalf("decode sanitized JSON export: %v", err)
	}
	if _, ok := result["entry"]; !ok {
		t.Fatalf("JSON export omitted entry: %s", encoded)
	}
}
