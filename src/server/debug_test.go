package server

import (
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/handler"
	"github.com/webappsgo/caslink/src/server/routecontract"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

func TestDebugRoutesRequireFlagAndOperatorToken(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		router := chi.NewRouter()
		token := "debug-test-token"
		hash := sha256.Sum256([]byte(token))
		server := &Server{config: &config.ServerConfig{CLI: config.ServerCLI{Debug: enabled}}, operatorTokenHash: hash[:]}
		server.registerDebugRoutes(router, &handler.PagesHandler{})
		request := httptest.NewRequest(http.MethodGet, "/debug/memory", nil)
		if !enabled {
			if router.Match(chi.NewRouteContext(), http.MethodGet, request.URL.Path) {
				t.Fatal("debug route was registered without the explicit debug flag")
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusNotFound {
				t.Fatalf("debug request without the explicit flag returned %d, want %d", response.Code, http.StatusNotFound)
			}
			continue
		}
		unauthorized := httptest.NewRecorder()
		router.ServeHTTP(unauthorized, request)
		if unauthorized.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated debug request status = %d, want %d", unauthorized.Code, http.StatusUnauthorized)
		}
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), "application/json") {
			t.Fatalf("authenticated debug request status/content-type = %d/%q", response.Code, response.Header().Get("Content-Type"))
		}
	}
}

func TestComponentExampleOnDisabledState(t *testing.T) {
	for _, component := range []string{"toggle", "checkbox", "radio"} {
		html := componentExample("en", component, "on-disabled", "")
		if !strings.Contains(html, "checked") || !strings.Contains(html, "disabled") {
			t.Errorf("%s on-disabled example lacks checked or disabled state: %s", component, html)
		}
	}
}

func TestComponentExampleRendersAccessibleStateSemantics(t *testing.T) {
	cases := []struct {
		component string
		state     string
		want      []string
	}{
		{component: "button", state: "active", want: []string{`aria-pressed="true"`}},
		{component: "button", state: "loading", want: []string{`aria-busy="true"`, `class="spinner"`}},
		{component: "button", state: "focus-visible", want: []string{`autofocus`, `tabindex="0"`}},
		{component: "code-copy", state: "default", want: []string{`class="onion-address" tabindex="0"`, `class="i2p-address" tabindex="0"`}},
		{component: "input", state: "invalid", want: []string{`aria-invalid="true"`, `class="form-group-error"`}},
		{component: "checkbox", state: "indeterminate", want: []string{`role="checkbox"`, `aria-checked="mixed"`}},
		{component: "tile", state: "selected", want: []string{`aria-checked="true"`, `class="tile-check"`}},
	}
	for _, test := range cases {
		t.Run(test.component+"/"+test.state, func(t *testing.T) {
			got := componentExample("en", test.component, test.state, "")
			for _, want := range test.want {
				if !strings.Contains(got, want) {
					t.Errorf("example lacks %q: %s", want, got)
				}
			}
		})
	}
}

func TestComponentGalleryIncludesSharedPatternMatrix(t *testing.T) {
	want := map[string][]string{
		"search-form":        {"default", "hover", "active", "focus-visible", "disabled", "loading", "invalid", "no-results"},
		"url-shortener-form": {"default", "hover", "active", "focus-visible", "disabled", "loading", "invalid", "created"},
		"filter-bar":         {"default", "invalid"},
		"result-list":        {"default", "no-results"},
		"result-item":        {"default", "hover", "focus-visible", "long-content"},
		"pagination":         {"first-page", "middle-page", "last-page", "one-page", "focus-visible"},
		"tag":                {"default", "hover", "focus-visible", "removable"},
		"stat":               {"short-value", "long-value"},
		"progress":           {"determinate", "indeterminate"},
	}
	classes := map[string]string{
		"search-form": "search-form", "url-shortener-form": "url-shortener-form", "filter-bar": "filter-bar",
		"result-list": "result-list", "result-item": "result-item",
		"pagination": "pagination", "tag": "tag", "stat": "stat-value",
		"progress": "progress",
	}
	components := componentGalleryComponents("en")
	for name, states := range want {
		var found *galleryComponent
		for i := range components {
			if components[i].Name == name {
				found = &components[i]
				break
			}
		}
		if found == nil {
			t.Errorf("gallery is missing shared component %q", name)
			continue
		}
		for _, state := range states {
			var example string
			for _, got := range found.States {
				if got.Name == state {
					example = string(got.Example)
					break
				}
			}
			if example == "" {
				t.Errorf("gallery component %q is missing state %q", name, state)
				continue
			}
			if !strings.Contains(example, `data-gallery-state="`+state+`"`) {
				t.Errorf("gallery component %q state %q is not exposed to the state styling", name, state)
			}
			if !strings.Contains(example, classes[name]) {
				t.Errorf("gallery component %q state %q is missing shared class %s: %s", name, state, classes[name], example)
			}
			if name == "tag" && state == "removable" && (!strings.Contains(example, `method="post"`) || !strings.Contains(example, `name="csrf_token"`)) {
				t.Errorf("removable tag example is not a CSRF-protected POST form: %s", example)
			}
			if name == "url-shortener-form" && state == "default" && (!strings.Contains(example, `method="post"`) || !strings.Contains(example, `name="csrf_token"`) || !strings.Contains(example, `name="long_url"`) || !strings.Contains(example, `name="custom_code"`)) {
				t.Errorf("URL shortener example is not a complete CSRF-protected POST form: %s", example)
			}
		}
	}
}

func TestDebugComponentGalleryRendersSharedCatalogInBothThemesAndDirections(t *testing.T) {
	renderer, err := tmpl.New()
	if err != nil {
		t.Fatalf("create renderer: %v", err)
	}
	s := &Server{config: config.DefaultConfig(), renderer: renderer, Version: "1.2.3", BuildDate: "2026-12-06"}
	response := httptest.NewRecorder()
	s.handleDebugComponents(response, httptest.NewRequest(http.MethodGet, "/debug/components", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("gallery status = %d: %s", response.Code, response.Body.String())
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("gallery cache control = %q, want no-store", response.Header().Get("Cache-Control"))
	}
	body := response.Body.String()
	if !strings.Contains(body, "debug-gallery.js") {
		t.Fatal("component gallery did not load its declared scoped script")
	}
	if !strings.Contains(body, `href="/server/preferences#language"`) || !strings.Contains(body, ">English</a>") {
		t.Fatal("component gallery footer is missing the active language link")
	}
	for key, want := range map[string]string{
		"destination_url":      "Destination URL",
		"custom_code_optional": "Custom code (optional)",
		"shorten":              "Shorten",
		"short_url":            "Short URL",
	} {
		if got := debugGalleryText("en", key); got != want {
			t.Errorf("gallery translation %q = %q, want %q", key, got, want)
		}
		if strings.Contains(body, "debug.gallery."+key) {
			t.Errorf("rendered component gallery has unresolved translation key %q", key)
		}
	}
	for _, want := range []string{
		`data-theme="dark"`, `data-theme="light"`, `dir="ltr"`, `dir="rtl"`,
		`class="search-form"`, `class="filter-bar"`, `class="result-item"`, `class="pagination"`,
		`class="url-shortener-form"`, `data-gallery-state="created"`,
		`class="tag tag--removable"`, `class="stat-value"`, `class="progress progress-sm"`, `class="progress progress-lg"`,
		`name="csrf_token"`, `data-gallery-state="no-results"`, `data-gallery-state="indeterminate"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("rendered component gallery is missing %q", want)
		}
	}
	createdExample := componentExample("en", "url-shortener-form", "created", "")
	if strings.Contains(createdExample, `<li class="result-item" role="status">`) {
		t.Fatal("created URL shortener result uses status semantics on a list item")
	}
}

func TestDebugPprofRoutesRegisterThroughRouteRegistry(t *testing.T) {
	router := chi.NewRouter()
	registry := routecontract.NewRegistry(routecontract.Options{InternalPrefixes: []string{"/debug"}}, nil)
	wrapped := routecontract.WrapRouter(router, registry)
	tokenHash := sha256.Sum256([]byte("debug-test-token"))
	server := &Server{config: &config.ServerConfig{CLI: config.ServerCLI{Debug: true}}, operatorTokenHash: tokenHash[:]}
	server.registerDebugRoutes(wrapped, &handler.PagesHandler{})
	mounted := make(map[string]bool)
	for _, route := range registry.MountedRoutes() {
		mounted[route.Method+" "+route.Path] = true
	}
	for _, name := range []string{"heap", "goroutine", "allocs", "block", "mutex", "threadcreate"} {
		if !mounted[http.MethodGet+" /debug/pprof/"+name] {
			t.Errorf("pprof handler %q is not registered as a GET route", name)
		}
	}
	if !mounted[http.MethodPost+" /debug/pprof/symbol"] {
		t.Error("pprof symbol lookup is not registered as a POST route")
	}
}

func TestDebugSanitizerRedactsNestedSecretsAndURLs(t *testing.T) {
	input := map[string]any{
		"database":   map[string]any{"encryption_key": "key-value", "session_secret": "session-value"},
		"endpoint":   "redis://user:password-value@cache.invalid/0?api_key=query-value",
		"diagnostic": "Authorization: Bearer bearer-value password=inline-value",
	}
	clean := sanitizeDebugValue(input, "").(map[string]any)
	database := clean["database"].(map[string]any)
	if database["encryption_key"] != "xxxxx" || database["session_secret"] != "xxxxx" {
		t.Fatalf("nested secret values were not redacted: %#v", database)
	}
	for _, secret := range []string{"password-value", "query-value", "bearer-value", "inline-value"} {
		if strings.Contains(clean["endpoint"].(string), secret) || strings.Contains(clean["diagnostic"].(string), secret) {
			t.Fatalf("sanitized debug values still contain %q", secret)
		}
	}
}

func TestDebugCmdlineOnlyReturnsBinaryName(t *testing.T) {
	original := os.Args
	os.Args = []string{"/opt/caslink/caslink", "--token", "sensitive-value"}
	t.Cleanup(func() { os.Args = original })
	response := httptest.NewRecorder()
	binaryCmdline(response, httptest.NewRequest(http.MethodGet, "/debug/pprof/cmdline", nil))
	if body := response.Body.String(); body != "caslink\n" {
		t.Fatalf("cmdline body = %q, want binary name only", body)
	}
}

func TestDebugVarsOmitsCmdlineAndProcessArguments(t *testing.T) {
	original := os.Args
	os.Args = []string{"/opt/caslink/caslink", "--token", "sensitive-value"}
	t.Cleanup(func() { os.Args = original })
	response := httptest.NewRecorder()
	(&Server{}).handleDebugVars(response, httptest.NewRequest(http.MethodGet, "/debug/vars", nil))
	body := response.Body.String()
	if strings.Contains(body, `"cmdline"`) || strings.Contains(body, "sensitive-value") || strings.Contains(body, "--token") {
		t.Fatalf("debug vars included cmdline or leaked process arguments: %s", body)
	}
}
