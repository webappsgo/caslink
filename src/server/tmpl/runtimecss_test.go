package tmpl

import (
	"strings"
	"testing"
)

func TestRuntimeCSSUsesInputHashAndEmitsConfiguredTokens(t *testing.T) {
	if body, stamp := RuntimeCSS("", 3, 5); body != nil || stamp != "" {
		t.Fatalf("RuntimeCSS(defaults) = %q, %q; want no generated sheet", body, stamp)
	}
	body, stamp := RuntimeCSS("#bd93f9", 4, 6)
	if len(body) == 0 || stamp == "" {
		t.Fatal("RuntimeCSS(custom values) returned no stylesheet or hash")
	}
	for _, required := range []string{"@layer tokens", "--toast-duration: 4s", "--toast-duration-warning: 6s", "--color-primary:", "--color-primary-bg:", "html.theme-light", "html.theme-auto"} {
		if !strings.Contains(string(body), required) {
			t.Errorf("generated stylesheet is missing %q: %s", required, body)
		}
	}
	if got := RuntimeCSSURL("/prefix", "#bd93f9", 4, 6); got != "/prefix/static/css/runtime.css?v"+"="+stamp {
		t.Fatalf("RuntimeCSSURL() = %q, want config-hash URL", got)
	}
}

func TestRuntimeCSSIgnoresInvalidAccent(t *testing.T) {
	body, _ := RuntimeCSS("red", 4, 5)
	if strings.Contains(string(body), "--color-primary:") {
		t.Fatalf("invalid accent was emitted into runtime CSS: %s", body)
	}
}
