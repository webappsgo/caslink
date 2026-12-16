package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/config"
)

func TestLLMSTxtUsesRequestAuthorityAndSharedOperations(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.BaseURL = "/base"
	cfg.Server.Domains = []string{"example.com"}
	cfg.Server.Branding.Description = "A test URL service"
	cfg.Server.Contact.General.Email = "api@example.test"
	cfg.Server.Contact.Security.Email = "security@example.test"
	cfg.Web.LLMS.IncludeEndpoints = true
	cfg.Web.LLMS.IncludeSchemas = true
	router := chi.NewRouter()
	router.Route(cfg.Server.APIBasePath(), func(api chi.Router) {
		api.Get("/server/healthz", func(http.ResponseWriter, *http.Request) {})
		api.Post("/server/auth/login", func(http.ResponseWriter, *http.Request) {})
		api.Post("/users/tokens", func(http.ResponseWriter, *http.Request) {})
		api.Get("/server/administration/settings", func(http.ResponseWriter, *http.Request) {})
	})
	s := &Server{config: cfg, router: router}
	req := httptest.NewRequest(http.MethodGet, "https://example.com/base/llms.txt", nil)
	body := s.buildLLMS(req)
	for _, expected := range []string{
		"Base URL: https://example.com/base/api/v1",
		"POST /server/auth/login -",
		"POST /users/tokens -",
		"(no auth)",
		"Bearer token required",
		"api@example.test",
		"security@example.test",
		"Request schema:",
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("llms.txt missing %q", expected)
		}
	}
	if strings.Contains(body, "/server/administration/settings") {
		t.Error("admin operation was included in llms.txt")
	}
}

func TestLLMSOverrideRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "web", ".well-known"), 0700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(dir, "outside.txt")
	if err := os.WriteFile(outside, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	override := filepath.Join(dir, "web", ".well-known", "llms.txt")
	if err := os.Symlink(outside, override); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	s := &Server{dataDir: dir}
	if _, ok := s.llmsOverride(); ok {
		t.Fatal("symlink override must be rejected")
	}
}

func TestLLMSOverrideRejectsSymlinkWellKnownDirectory(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.MkdirAll(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "llms.txt"), []byte("override"), 0600); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "web", ".well-known")
	if err := os.MkdirAll(filepath.Dir(root), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, root); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, ok := (&Server{dataDir: dir}).llmsOverride(); ok {
		t.Fatal("symlink .well-known directory must be rejected")
	}
}

func TestLLMSCustomSectionsAreBoundedAndMarkdownSafe(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Web.LLMS.CustomSections = []config.LLMSCustomSection{{Title: "Title\n## Injected", Content: "<script>alert(1)</script> [bad](//evil.test) [also bad](\\\\evil.test) [good](https://example.test/path)"}}
	for i := 0; i < 11; i++ {
		cfg.Web.LLMS.CustomSections = append(cfg.Web.LLMS.CustomSections, config.LLMSCustomSection{Title: "Section", Content: "body"})
	}
	s := &Server{config: cfg}
	body := s.buildLLMS(httptest.NewRequest(http.MethodGet, "https://example.test/llms.txt", nil))
	if strings.Contains(body, "\n## Injected\n") || strings.Contains(body, "<script>") || strings.Contains(body, "(//evil.test)") || strings.Contains(body, `(\\evil.test)`) {
		t.Fatalf("unsafe custom section content was rendered: %s", body)
	}
	if !strings.Contains(body, "[good](https://example.test/path)") {
		t.Fatalf("safe HTTPS link missing: %s", body)
	}
	if strings.Count(body, "## Section") > 9 {
		t.Fatalf("more than ten custom sections rendered: %d", strings.Count(body, "## Section"))
	}
}

func TestSafeMarkdownURL(t *testing.T) {
	for _, test := range []struct {
		value string
		want  bool
	}{
		{"https://example.test/a", true}, {"/relative/path", true}, {"relative/path", true},
		{"//example.test/path", false}, {`\\\\example.test/path`, false}, {"javascript:alert(1)", false},
	} {
		if got := safeMarkdownURL(test.value); got != test.want {
			t.Errorf("safeMarkdownURL(%q) = %v, want %v", test.value, got, test.want)
		}
	}
}

func TestLLMSTxtHeadHasNoBody(t *testing.T) {
	cfg := config.DefaultConfig()
	s := &Server{config: cfg, router: chi.NewRouter()}
	rec := httptest.NewRecorder()
	s.llmsTxt(rec, httptest.NewRequest(http.MethodHead, "/llms.txt", nil))
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("HEAD response = %d with %d bytes", rec.Code, rec.Body.Len())
	}
	if got := rec.Header().Get("Content-Type"); got != "text/plain; charset=utf-8" {
		t.Fatalf("Content-Type = %q", got)
	}
}
