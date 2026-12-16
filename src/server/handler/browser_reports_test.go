package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/logger"
)

func TestBrowserReportHandlerSanitizesAndAllowListsCSP(t *testing.T) {
	logDir := t.TempDir()
	logs, err := logger.New(logDir, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(logs.Close)
	handler := NewBrowserReportHandler(logs)
	handler.SetPolicy(1, 60, true, []byte("test-only-hash-salt"))
	handler.sample = func() float64 { return 0 }

	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/csp", strings.NewReader(`{"csp-report":{"document-uri":"https://example.test/path?token=private-value","blocked-uri":"http://10.0.0.1/script.js","script-sample":"inline data","extra":"must-not-appear"}}`))
	request.Header.Set("Content-Type", "application/csp-report")
	request.RemoteAddr = "198.51.100.23:43210"
	request.Header.Set("User-Agent", "TestBrowser/1")
	request = withReportName(request, "csp")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 {
		t.Fatalf("CSP response = %d %q, want empty 204", response.Code, response.Body.String())
	}
	logBytes, err := os.ReadFile(filepath.Join(logDir, "security.log"))
	if err != nil {
		t.Fatal(err)
	}
	logText := string(logBytes)
	for _, forbidden := range []string{"private-value", "must-not-appear", "10.0.0.1", "198.51.100.23"} {
		if strings.Contains(logText, forbidden) {
			t.Errorf("security report log contains forbidden value %q: %s", forbidden, logText)
		}
	}
	for _, expected := range []string{"security.browser_report", "https://example.test/path", "http://redacted/script.js", "TestBrowser/1"} {
		if !strings.Contains(logText, expected) {
			t.Errorf("security report log does not contain %q: %s", expected, logText)
		}
	}
}

func TestBrowserReportHandlerAcceptsModernReportsAndRateLimitsByIP(t *testing.T) {
	logDir := t.TempDir()
	logs, err := logger.New(logDir, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(logs.Close)
	handler := NewBrowserReportHandler(logs)
	handler.SetPolicy(1, 1, false, nil)

	post := func() *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/deprecation", strings.NewReader(`[{"type":"deprecation","age":1,"url":"https://example.test/a?access_token=hidden","user_agent":"Browser/2","body":{"id":"feature-x","message":"old API","secret":"drop"},"extra":"drop"}]`))
		request.Header.Set("Content-Type", "application/reports+json")
		request.RemoteAddr = "198.51.100.24:54321"
		request = withReportName(request, "deprecation")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	first := post()
	if first.Code != http.StatusNoContent || first.Body.Len() != 0 {
		t.Fatalf("first report response = %d %q, want empty 204", first.Code, first.Body.String())
	}
	second := post()
	if second.Code != http.StatusTooManyRequests || second.Body.Len() != 0 {
		t.Fatalf("rate-limited report response = %d %q, want empty 429", second.Code, second.Body.String())
	}
	logBytes, err := os.ReadFile(filepath.Join(logDir, "server.log"))
	if err != nil {
		t.Fatal(err)
	}
	logText := string(logBytes)
	for _, forbidden := range []string{"hidden", `"extra"`, `"secret"`} {
		if strings.Contains(logText, forbidden) {
			t.Errorf("server report log contains forbidden value %q: %s", forbidden, logText)
		}
	}
	for _, expected := range []string{"server.browser_report", "https://example.test/a", `"id":"feature-x"`} {
		if !strings.Contains(logText, expected) {
			t.Errorf("server report log does not contain %q: %s", expected, logText)
		}
	}
}

func TestBrowserReportHandlerRejectsMalformedAndUnknownReports(t *testing.T) {
	handler := NewBrowserReportHandler(nil)
	for _, test := range []struct {
		name, contentType, body string
		want                    int
	}{
		{"csp", "application/reports+json", "{", http.StatusBadRequest},
		{"csp", "text/plain", "{}", http.StatusBadRequest},
		{"unknown", "application/reports+json", "[]", http.StatusNotFound},
	} {
		t.Run(test.name+"/"+test.contentType, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/"+test.name+"?lang=fr", strings.NewReader(test.body))
			request.Header.Set("Content-Type", test.contentType)
			request = withReportName(request, test.name)
			response := httptest.NewRecorder()
			i18n.LanguageMiddleware(handler).ServeHTTP(response, request)
			if response.Code != test.want {
				t.Fatalf("response status = %d, want %d", response.Code, test.want)
			}
			if strings.Contains(response.Body.String(), test.body) {
				t.Fatal("response echoed untrusted report data")
			}
			if test.want == http.StatusBadRequest {
				if want := i18n.T("fr", "errors.bad_request"); !strings.Contains(response.Body.String(), want) {
					t.Fatalf("French report error missing translated message %q: %s", want, response.Body.String())
				}
			}
		})
	}
}

func withReportName(request *http.Request, name string) *http.Request {
	ctx := chi.NewRouteContext()
	ctx.URLParams.Add("name", name)
	return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, ctx))
}
