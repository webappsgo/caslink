package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

func newGraphQLConsoleTestHandler(t *testing.T) http.HandlerFunc {
	t.Helper()
	renderer, err := tmpl.New()
	if err != nil {
		t.Fatalf("tmpl.New() error = %v", err)
	}
	cfg := config.DefaultConfig()
	cfg.Server.Branding.Title = "Example Caslink"
	return GraphQLConsole(renderer, cfg, "1.2.3")
}

func TestGraphQLConsoleUsesSharedLocalizedLayoutAndWorksWithoutJavaScript(t *testing.T) {
	handler := newGraphQLConsoleTestHandler(t)
	r := httptest.NewRequest(http.MethodGet, "/server/docs/graphql?theme=invalid", nil)
	w := httptest.NewRecorder()
	handler(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("GET status = %d, body=%s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	for _, want := range []string{
		"<html lang=\"en\"",
		"GraphQL Explorer — Example Caslink",
		`aria-label="GraphQL Explorer — Example Caslink"`,
		`class="page-lead"`,
		`id="graphiql"`,
		`/static/vendor/graphiql/`,
		`/static/js/pages/docs-graphiql.js`,
		`<noscript>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GraphQL console is missing %q", want)
		}
	}
	bodyStart := strings.Index(body, "<body>")
	if stylesheet := strings.Index(body, "/static/vendor/graphiql/graphiql-3.8.3.min.css"); stylesheet < 0 || bodyStart < 0 || stylesheet > bodyStart {
		t.Error("GraphiQL vendor stylesheet must load from the document head")
	}
	if stylesheet := strings.Index(body, "/static/css/graphql-theme.css"); stylesheet < 0 || bodyStart < 0 || stylesheet > bodyStart {
		t.Error("GraphiQL theme stylesheet must load from the document head")
	}
}

func TestGraphQLConsoleProvidesTextBrowserGetForm(t *testing.T) {
	handler := newGraphQLConsoleTestHandler(t)
	r := httptest.NewRequest(http.MethodGet, "/server/docs/graphql", nil)
	r.Header.Set("User-Agent", "Lynx/2.9")
	w := httptest.NewRecorder()
	handler(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("GET status = %d, body=%s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	for _, want := range []string{`<form method="get" action="/api/v1/server/graphql">`, `name="query"`} {
		if !strings.Contains(body, want) {
			t.Errorf("GraphQL text-browser page is missing %q", want)
		}
	}
	for _, notWant := range []string{"docs-graphiql.js", "/static/vendor/graphiql/"} {
		if strings.Contains(body, notWant) {
			t.Errorf("text-browser page includes interactive asset %q", notWant)
		}
	}
}
