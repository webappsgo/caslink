package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

func TestSwaggerConsoleUsesSharedShellAndValidatesTheme(t *testing.T) {
	renderer, err := tmpl.New()
	if err != nil {
		t.Fatal(err)
	}
	handler := i18n.LanguageMiddleware(SwaggerConsole(renderer, config.DefaultConfig(), "test-version"))
	for _, test := range []struct {
		query string
		want  string
	}{
		{"?theme=light", `data-theme="light"`},
		{"?theme=invalid", `data-theme="dark"`},
		{"?lang=es", `data-spec-url="`},
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/server/docs/swagger"+test.query, nil))
		skipLink := "Skip to main content"
		if test.query == "?lang=es" {
			skipLink = i18n.T("es", "nav.skip_to_content")
		}
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "<!DOCTYPE html>") || !strings.Contains(w.Body.String(), skipLink) || !strings.Contains(w.Body.String(), test.want) {
			t.Errorf("Swagger page query %q failed shell/theme checks: status=%d body=%s", test.query, w.Code, w.Body.String())
		}
		body := w.Body.String()
		sectionStart := strings.Index(body, `<section class="section-card" aria-labelledby="swagger-console-title">`)
		specLink := strings.Index(body, `href="/api/v1/server/swagger`)
		if sectionStart < 0 || specLink < sectionStart {
			t.Error("plain API specification link must be inside the labelled Swagger tool card")
		}
		bodyStart := strings.Index(body, "<body>")
		if stylesheet := strings.Index(body, "/server/docs/swagger/static/swagger-ui.css"); stylesheet < 0 || bodyStart < 0 || stylesheet > bodyStart {
			t.Error("Swagger vendor stylesheet must load from the document head")
		}
		if stylesheet := strings.Index(body, "/static/css/swagger-theme.css"); stylesheet < 0 || bodyStart < 0 || stylesheet > bodyStart {
			t.Error("Swagger theme stylesheet must load from the document head")
		}
		if test.query == "?lang=es" {
			start := strings.Index(body, `<div id="swagger-ui"`)
			if start < 0 {
				t.Fatalf("Swagger mount is missing")
			}
			end := strings.Index(body[start:], ">")
			if end < 0 || !strings.Contains(body[start:start+end], "?lang=es") || !strings.Contains(body, `<html lang="es"`) {
				t.Errorf("Swagger spec URL does not preserve the selected language: %s", body)
			}
		}
	}
}
