package tmpl

import (
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	commonformat "github.com/webappsgo/caslink/src/common/format"
	"github.com/webappsgo/caslink/src/common/i18n"
	"golang.org/x/net/html"
)

func TestEmbeddedTemplateClassesHaveStylesheetRules(t *testing.T) {
	styled := make(map[string]struct{})
	for _, name := range []string{"common.css", "components.css", "public.css", "admin.css"} {
		css, err := staticFS.ReadFile("static/css/" + name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		for _, match := range cssClassNames.FindAll(css, -1) {
			styled[strings.TrimPrefix(string(match), ".")] = struct{}{}
		}
	}
	if _, ok := styled["status-icon"]; ok {
		t.Fatal("status-icon is a required hook class and must remain unstyled until AI.md catalogs it")
	}
	actions := regexp.MustCompile(`(?s)\{\{.*?\}\}`)

	err := fs.WalkDir(templateFS, ".", func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() || !strings.HasSuffix(path, ".tmpl") {
			return walkErr
		}
		source, err := fs.ReadFile(templateFS, path)
		if err != nil {
			return err
		}
		document, err := html.Parse(strings.NewReader(actions.ReplaceAllString(string(source), " ")))
		if err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
		var visit func(*html.Node)
		visit = func(node *html.Node) {
			if node.Type == html.ElementNode {
				var classes []string
				for _, attribute := range node.Attr {
					if attribute.Key != "class" {
						continue
					}
					classes = append(classes, strings.Fields(attribute.Val)...)
				}
				hasStyledClass := false
				for _, class := range classes {
					if _, ok := styled[class]; ok {
						hasStyledClass = true
					}
				}
				for _, class := range classes {
					if class == "status-icon" {
						continue
					}
					if class == "dark" || strings.HasPrefix(class, "theme-") {
						continue
					}
					if class == "nav-toggle-label" || class == "nav-menu-toggle" {
						t.Errorf("%s: legacy navigation class .%s is not allowed", path, class)
						continue
					}
					if _, ok := styled[class]; ok || strings.HasPrefix(class, "page-") {
						continue
					}
					if !hasStyledClass {
						t.Errorf("%s: hook-only class .%s must accompany a styled component class", path, class)
					}
				}
			}
			for child := node.FirstChild; child != nil; child = child.NextSibling {
				visit(child)
			}
		}
		visit(document)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestStateChangingTemplateFormsIncludeCSRFToken(t *testing.T) {
	formPattern := regexp.MustCompile(`(?is)<form\b[^>]*>.*?</form\s*>`)
	methodPattern := regexp.MustCompile(`(?i)\bmethod\s*=\s*["']?(post|put|patch|delete)\b`)
	tokenPattern := regexp.MustCompile(`(?i)\bname\s*=\s*["']csrf_token["']`)
	formCount := 0
	err := fs.WalkDir(templateFS, ".", func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".tmpl") {
			return nil
		}
		content, err := fs.ReadFile(templateFS, path)
		if err != nil {
			return err
		}
		for _, form := range formPattern.FindAll(content, -1) {
			method := methodPattern.FindSubmatch(form)
			if method == nil {
				continue
			}
			formCount++
			if !tokenPattern.Match(form) {
				return fmt.Errorf("%s has a %s form without a csrf_token field", path, strings.ToUpper(string(method[1])))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if formCount == 0 {
		t.Fatal("no state-changing template forms were checked")
	}
}

func TestBreadcrumbLandmarksUseLocalizedName(t *testing.T) {
	navPattern := regexp.MustCompile(`(?is)<nav\b[^>]*\bclass="[^"]*\bbreadcrumb\b[^"]*"[^>]*>`)
	wantLabel := `aria-label="{{t .Lang "nav.breadcrumb"}}"`
	count := 0
	err := fs.WalkDir(templateFS, ".", func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".tmpl") {
			return nil
		}
		source, err := fs.ReadFile(templateFS, path)
		if err != nil {
			return err
		}
		for _, nav := range navPattern.FindAll(source, -1) {
			count++
			if !strings.Contains(string(nav), wantLabel) {
				return fmt.Errorf("%s has a breadcrumb landmark without the translated breadcrumb label", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if count == 0 {
		t.Fatal("no breadcrumb navigation landmarks were checked")
	}
}

func TestNewParsesAllTemplates(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatalf("New() returned error: %v", err)
	}
	if r == nil {
		t.Fatal("New() returned nil Renderer")
	}
	if len(r.pages) == 0 {
		t.Fatal("New() parsed zero pages")
	}
	if _, ok := r.pages["template/page/dashboard.tmpl"]; !ok {
		t.Error("expected template/page/dashboard.tmpl to be parsed")
	}
	other, err := New()
	if err != nil {
		t.Fatalf("second New() returned error: %v", err)
	}
	if r.pages["template/page/dashboard.tmpl"] != other.pages["template/page/dashboard.tmpl"] {
		t.Error("New() did not reuse the process-wide parsed page templates")
	}
}

func TestSharedFormattingTemplateFunctions(t *testing.T) {
	renderer, err := New()
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	formatSource, err := renderer.pages["template/page/error.tmpl"].Clone()
	if err != nil {
		t.Fatalf("clone formatting template source: %v", err)
	}
	formatTemplate, err := formatSource.New("format-check").Parse(`{{count .Lang .Count}}|{{countInt64 .Lang .LongCount}}|{{count64 .Lang .LargeCount}}|{{duration .Lang .Seconds}}|{{timestamp .Lang .Timezone .DateFormat .TimeFormat .Time}}`)
	if err != nil {
		t.Fatalf("parse formatting template: %v", err)
	}
	var output strings.Builder
	data := struct {
		Lang       string
		Timezone   string
		DateFormat string
		TimeFormat string
		Count      int
		LongCount  int64
		LargeCount uint64
		Seconds    int64
		Time       time.Time
	}{Lang: "en", Timezone: "America/Los_Angeles", DateFormat: "MM/DD/YYYY", TimeFormat: "12h", Count: 12847, LongCount: 12847, LargeCount: 12847, Seconds: 3660, Time: time.Date(2026, time.January, 5, 14, 3, 7, 0, time.UTC)}
	if err := formatTemplate.Execute(&output, data); err != nil {
		t.Fatalf("execute formatting template: %v", err)
	}
	location, _ := time.LoadLocation(data.Timezone)
	want := "12,847|12,847|12,847|1 hour 1 minute|" + commonformat.FormatTimeWithPreferences(data.Time, data.Lang, location, data.DateFormat, data.TimeFormat)
	if output.String() != want {
		t.Fatalf("format template output = %q, want %q", output.String(), want)
	}
}

func TestRenderKnownPage(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatalf("New() returned error: %v", err)
	}

	// Error pages carry optional maintenance diagnostics.
	const name = "template/page/error.tmpl"
	if _, ok := r.pages[name]; !ok {
		t.Fatalf("expected %s to be parsed", name)
	}

	w := httptest.NewRecorder()
	r.Render(w, name, struct {
		Data
		Code                      int
		Title                     string
		Message                   string
		Maintenance               any
		MissingMaintenanceContact bool
	}{
		Data: Data{Lang: "en", Direction: "ltr", Theme: "dark", AppName: "Caslink"},
		Code: 404, Title: "Not Found", Message: "The page you requested does not exist.",
	})

	if ct := w.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Errorf("Content-Type = %q, want text/html; charset=utf-8", ct)
	}
	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d, body=%q", w.Code, http.StatusOK, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Not Found") {
		t.Errorf("body does not contain rendered Title: %q", w.Body.String())
	}
}

func TestAdminLayoutShowsDatabaseMirrorFallbackBanner(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatalf("New() returned error: %v", err)
	}
	message := "Database degraded: the remote database is unreachable (connection failure); running from the local SQLite mirror. Fix the remote database now: writes are kept locally and synced when it returns."
	r.SetDatabaseDegradedCheck(func() bool { return true }, message)
	w := httptest.NewRecorder()
	r.Render(w, "template/admin/generic.tmpl", map[string]any{
		"Lang": "en", "Direction": "ltr", "Theme": "dark", "AppName": "Caslink",
		"BasePath": "/", "MaintenanceShell": false, "Username": "admin", "CSRFToken": "token",
		"ToastDuration": 3, "ToastWarningDuration": 5,
	})
	if w.Code != http.StatusOK {
		t.Fatalf("admin page status = %d, want 200: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `role="alert"`) || !strings.Contains(w.Body.String(), message) {
		t.Fatalf("degraded admin page omitted the database mirror alert: %s", w.Body.String())
	}
}

func TestRenderKeepsDatabaseDegradedStatePerRenderer(t *testing.T) {
	first, err := New()
	if err != nil {
		t.Fatalf("first New() returned error: %v", err)
	}
	second, err := New()
	if err != nil {
		t.Fatalf("second New() returned error: %v", err)
	}
	firstMessage := "First renderer database status."
	secondMessage := "Second renderer database status."
	first.SetDatabaseDegradedCheck(func() bool { return true }, firstMessage)
	second.SetDatabaseDegradedCheck(func() bool { return true }, secondMessage)
	data := map[string]any{
		"Lang": "en", "Direction": "ltr", "Theme": "dark", "AppName": "Caslink",
		"BasePath": "/", "MaintenanceShell": false, "Username": "admin", "CSRFToken": "token",
		"ToastDuration": 3, "ToastWarningDuration": 5,
	}
	for _, test := range []struct {
		name     string
		renderer *Renderer
		message  string
	}{
		{name: "first", renderer: first, message: firstMessage},
		{name: "second", renderer: second, message: secondMessage},
	} {
		t.Run(test.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			test.renderer.Render(w, "template/admin/generic.tmpl", data)
			if w.Code != http.StatusOK {
				t.Fatalf("admin page status = %d, want 200: %s", w.Code, w.Body.String())
			}
			if !strings.Contains(w.Body.String(), test.message) {
				t.Fatalf("admin page omitted its renderer-specific database alert: %s", w.Body.String())
			}
		})
	}
}

func TestTemplatePathAppliesRequestPrefix(t *testing.T) {
	if got := TemplatePath("/project", "/server/help"); got != "/project/server/help" {
		t.Fatalf("TemplatePath() = %q, want /project/server/help", got)
	}
	if got := TemplatePath("/project", "/users/", "alice"); got != "/project/users/alice" {
		t.Fatalf("TemplatePath() with fragments = %q, want /project/users/alice", got)
	}
	if got := TemplatePath("/project", "/"); got != "/project/" {
		t.Fatalf("TemplatePath() for root = %q, want /project/", got)
	}
	if got := TemplatePath("", "/server/help"); got != "/server/help" {
		t.Fatalf("TemplatePath() without prefix = %q, want /server/help", got)
	}
	if got := TemplatePath("/project", "https://login.example/authorize"); got != "https://login.example/authorize" {
		t.Fatalf("TemplatePath() changed an absolute URL: %q", got)
	}
}

func TestRenderPrefixesTemplatePathsPerRequest(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatalf("New() returned error: %v", err)
	}
	w := httptest.NewRecorder()
	r.Render(w, "template/page/error.tmpl", struct {
		Data
		Code                      int
		Title                     string
		Message                   string
		Maintenance               any
		MissingMaintenanceContact bool
	}{Data: Data{BaseURL: "/project", BuildStamp: "test-build", Lang: "en", Direction: "ltr", Theme: "dark", AppName: "Caslink"}, Code: 404, Title: "Not Found", Message: "Missing"})
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
	}
	if !strings.Contains(w.Body.String(), `href="/project/"`) || !strings.Contains(w.Body.String(), `href="/project/static/css/common.css?v=`) {
		t.Errorf("rendered page did not apply its request base path: %q", w.Body.String())
	}
}

func TestRenderUnknownPageReturns500(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatalf("New() returned error: %v", err)
	}

	w := httptest.NewRecorder()
	r.Render(w, "template/page/does-not-exist.tmpl", nil)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", w.Code, http.StatusInternalServerError)
	}
	if !strings.Contains(w.Body.String(), i18n.T(i18n.DefaultLanguage(), "errors.server_error_title")) || !strings.Contains(w.Body.String(), i18n.T(i18n.DefaultLanguage(), "errors.server_error_message")) {
		t.Errorf("body = %q, want the themed internal error page", w.Body.String())
	}
}

func TestStaticHandlerServesEmbeddedFiles(t *testing.T) {
	h := StaticHandler()

	req := httptest.NewRequest(http.MethodGet, "/static/css/common.css", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d, body=%q", w.Code, http.StatusOK, w.Body.String())
	}
	if w.Body.Len() == 0 {
		t.Error("expected non-empty common.css body")
	}

	avatarRequest := httptest.NewRequest(http.MethodGet, "/static/icons/avatar-default.svg", nil)
	avatarResponse := httptest.NewRecorder()
	h.ServeHTTP(avatarResponse, avatarRequest)
	if avatarResponse.Code != http.StatusOK || !strings.Contains(avatarResponse.Header().Get("Content-Type"), "image/svg+xml") || !strings.Contains(avatarResponse.Body.String(), "<svg") {
		t.Fatalf("default avatar static response = %d %q %q", avatarResponse.Code, avatarResponse.Header().Get("Content-Type"), avatarResponse.Body.String())
	}
}

func TestStaticHandlerMissingFile404s(t *testing.T) {
	h := StaticHandler()

	req := httptest.NewRequest(http.MethodGet, "/static/does-not-exist.css", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want %d", w.Code, http.StatusNotFound)
	}
}

func TestUptimeIncreasesOverTime(t *testing.T) {
	first := Uptime()
	time.Sleep(1100 * time.Millisecond)
	second := Uptime()

	if second <= first {
		t.Errorf("Uptime did not increase: first=%d second=%d", first, second)
	}
	if first < 0 || second < 0 {
		t.Errorf("Uptime returned negative value: first=%d second=%d", first, second)
	}
}
