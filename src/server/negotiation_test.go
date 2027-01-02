package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/server/routecontract"
)

func TestContentNegotiationMiddlewareRendersFrontendHTMLAsText(t *testing.T) {
	handler := ContentNegotiationMiddleware("/api/v1")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<main><h1>Welcome</h1><p>Read <a href="/help">help</a>.</p><form><button>Ignore</button></form><script>ignore()</script></main>`))
	}))

	request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	request.Header.Set("User-Agent", "curl/8.7.1")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if got := response.Header().Get("Content-Type"); got != "text/plain; charset=utf-8" {
		t.Fatalf("Content-Type = %q", got)
	}
	body := response.Body.String()
	for _, want := range []string{"WELCOME", "Read help [/help]."} {
		if !strings.Contains(body, want) {
			t.Errorf("text response missing %q: %q", want, body)
		}
	}
	for _, unwanted := range []string{"Ignore", "ignore()", "<main>"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("text response contains %q: %q", unwanted, body)
		}
	}
	if !strings.Contains(response.Header().Get("Vary"), "User-Agent") {
		t.Errorf("Vary = %q, want User-Agent", response.Header().Get("Vary"))
	}
}

func TestContentNegotiationMiddlewareServesNoJavaScriptHTMLToTextBrowsers(t *testing.T) {
	handler := contentNegotiationMiddleware("/api/v1", "admin")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<main><h1>Settings</h1><form method="post" action="/server/admin/settings" onclick="bad()"><button type="submit">Save</button><button type="button">Toggle</button></form><script>bad()</script></main>`))
	}))
	request := httptest.NewRequest(http.MethodPost, "/server/admin/settings", nil)
	request.Header.Set("User-Agent", "Lynx/2.9")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	body := response.Body.String()
	if response.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("Content-Type = %q", response.Header().Get("Content-Type"))
	}
	for _, want := range []string{`<form method="post" action="/server/admin/settings">`, "Save", "Settings"} {
		if !strings.Contains(body, want) {
			t.Errorf("no-JS HTML missing %q: %s", want, body)
		}
	}
	for _, unwanted := range []string{"<script", "bad()", "Toggle", "onclick"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("no-JS HTML contains %q: %s", unwanted, body)
		}
	}
}

func TestAPITextExtensionOverridesJSONAccept(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/api/v1/items.txt", nil)
	request.Header.Set("Accept", "application/json")
	if !shouldRenderText(request, true) {
		t.Fatal(".txt API path did not take precedence over Accept: application/json")
	}
}

func TestContentNegotiationKeepsServerAdminPagesAsHTMLForHTTPTools(t *testing.T) {
	handler := contentNegotiationMiddleware("/api/v1", "admin")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<main><script>setup()</script><h1>Admin</h1></main>`))
	}))
	request := httptest.NewRequest(http.MethodGet, "/server/admin/settings", nil)
	request.Header.Set("User-Agent", "curl/8.7.1")
	request.Header.Set("Accept", "text/plain")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Header().Get("Content-Type") != "text/html; charset=utf-8" || !strings.Contains(response.Body.String(), "<script>") {
		t.Fatalf("admin response = %q, %q", response.Header().Get("Content-Type"), response.Body.String())
	}
}

func TestHTML2TextConverterNumbersOrderedListsAndRendersTables(t *testing.T) {
	got := HTML2TextConverter(`<h2>Items</h2><ol><li>First</li><li>Second</li></ol><table><thead><tr><th>Name</th><th>Value</th></tr></thead><tbody><tr><td>one</td><td>1</td></tr></tbody></table>`, 80)
	for _, want := range []string{"─── Items ───", "1. First", "2. Second", "┌", "┼", "│ Name", "│ one"} {
		if !strings.Contains(got, want) {
			t.Errorf("HTML2TextConverter output missing %q: %s", want, got)
		}
	}
}

func TestContentNegotiationMiddlewareReturnsPlainTextForTextBrowserAPI(t *testing.T) {
	handler := ContentNegotiationMiddleware("/api/v1")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"status":"healthy"}}`))
	}))
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	request.Header.Set("User-Agent", "Lynx/2.9")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if got := response.Header().Get("Content-Type"); got != "text/plain; charset=utf-8" {
		t.Fatalf("Content-Type = %q", got)
	}
	if strings.Contains(response.Body.String(), `"ok"`) || !strings.Contains(response.Body.String(), "status: healthy") {
		t.Fatalf("text body = %q", response.Body.String())
	}
}

func TestContentNegotiationMiddlewareHonorsJSONBeforeTextForAPI(t *testing.T) {
	handler := ContentNegotiationMiddleware("/api/v1")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"status":"healthy"}}`))
	}))
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	request.Header.Set("Accept", "application/json, text/plain")
	request.Header.Set("User-Agent", "curl/8.7.1")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if got := response.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Fatalf("Content-Type = %q, want JSON to take priority", got)
	}
}

func TestJSONAsTextUsesPlainTextFields(t *testing.T) {
	got, ok := jsonAsText([]byte(`{"ok":true,"data":{"status":"healthy"}}`))
	if !ok || !strings.Contains(got, "status: healthy") || strings.Contains(got, `"data"`) || !strings.Contains(got, "OK: Retrieved successfully") {
		t.Fatalf("jsonAsText() = %q, %v", got, ok)
	}
}

func TestSerializeAPITextUsesDeclaredPrimaryAndMessage(t *testing.T) {
	got, ok := serializeAPIText([]byte(`{"ok":true,"data":{"name":"Item one","id":"1"}}`), http.StatusOK, routecontract.Route{
		Method: http.MethodGet, Response: struct {
			Name string `json:"name"`
			ID   string `json:"id"`
		}{}, Primary: "name", Message: "Loaded item",
	})
	if !ok || got != "Item one\n" {
		t.Fatalf("primary serializer = %q, %v", got, ok)
	}
}

func TestSerializeAPITextPreservesJSONFieldOrderAndFlattensObjects(t *testing.T) {
	got, ok := serializeAPIText([]byte(`{"ok":true,"data":{"second":2,"stats":{"requests":7},"labels":["one","two"]}}`), http.StatusOK, routecontract.Route{Method: http.MethodGet})
	want := "OK: Retrieved successfully\nsecond: 2\nstats.requests: 7\nlabels: one, two\n"
	if !ok || got != want {
		t.Fatalf("object serializer = %q, %v, want %q", got, ok, want)
	}
}

func TestSerializeAPITextHandlesListsErrorsNoContentAndBinary(t *testing.T) {
	list, ok := serializeAPIText([]byte(`{"ok":true,"data":[{"id":"1"},{"id":"2"}]}`), http.StatusOK, routecontract.Route{Method: http.MethodGet})
	if !ok || list != "OK: 2 items found\nid: 1\n\nid: 2\n" {
		t.Fatalf("list serializer = %q, %v", list, ok)
	}
	errorText, ok := serializeAPIText([]byte(`{"ok":false,"error":"NOT_FOUND","message":"Missing"}`), http.StatusNotFound, routecontract.Route{Method: http.MethodGet})
	if !ok || errorText != "ERROR: NOT_FOUND: Missing\n" {
		t.Fatalf("error serializer = %q, %v", errorText, ok)
	}
	if text, ok := serializeAPIText(nil, http.StatusNoContent, routecontract.Route{Method: http.MethodDelete}); !ok || text != "" {
		t.Fatalf("204 serializer = %q, %v", text, ok)
	}
	if _, ok := serializeAPIText([]byte(`{"file":"bytes"}`), http.StatusOK, routecontract.Route{Binary: "application/octet-stream"}); ok {
		t.Fatal("binary success was serialized as text")
	}
}

func TestFrontendAPIPairPathUsesDeclaredContractOrCanonicalFallback(t *testing.T) {
	method, path := declaredFrontendAPIPath(routecontract.Route{PairedAPI: "GET /api/v1/server/other"}, "/server/page", "/api/v1")
	if method != http.MethodGet || path != "/api/v1/server/other" {
		t.Fatalf("declared pair = %q %q", method, path)
	}
	if got := frontendAPIPath("/server/about", "/api/v1"); got != "/api/v1/server/about" {
		t.Fatalf("fallback pair = %q", got)
	}
}

func TestFrontendJSONDispatchLeavesServerAdminPagesAsHTML(t *testing.T) {
	for _, path := range []string{"/server/admin", "/server/admin/settings", "/server/admin/users/1"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("Accept", "application/json")
		if shouldDispatchFrontendJSON(request, "/api/v1", "admin") {
			t.Errorf("server admin page %q was routed to its API representation", path)
		}
	}
	request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	request.Header.Set("Accept", "application/json")
	if !shouldDispatchFrontendJSON(request, "/api/v1", "admin") {
		t.Fatal("ordinary frontend JSON request was not routed to its API representation")
	}
}
