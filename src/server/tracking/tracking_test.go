package tracking

import (
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/config"
)

func TestBuildProviderOutputAndCSPOrigins(t *testing.T) {
	tests := []struct {
		name               string
		cfg                config.TrackingConfig
		tags, body, source string
	}{
		{"google", config.TrackingConfig{Type: "google", ID: "G-ABC123"}, "googletagmanager.com", "gtag('config'", "https://www.googletagmanager.com"},
		{"matomo", config.TrackingConfig{Type: "matomo", ID: "1", URL: "https://stats.example.test"}, "/matomo.js", "setSiteId", "https://stats.example.test"},
		{"fathom", config.TrackingConfig{Type: "fathom", ID: "site"}, "cdn.usefathom.com", "", "https://cdn.usefathom.com"},
		{"simple", config.TrackingConfig{Type: "simple"}, "scripts.simpleanalyticscdn.com", "", "https://scripts.simpleanalyticscdn.com"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			out, ok := Build(test.cfg, "/prefix/server/tracking.js")
			if !ok || !strings.Contains(out.Tags+out.Body, test.tags) || test.body != "" && !strings.Contains(out.Body, test.body) {
				t.Fatalf("unexpected provider output: ok=%t output=%+v", ok, out)
			}
			if test.body != "" && !strings.Contains(out.Tags, "/prefix/server/tracking.js") {
				t.Fatalf("same-origin script tag missing: %s", out.Tags)
			}
			script, _, _ := Sources(test.cfg)
			if len(script) == 0 || script[0] != test.source {
				t.Fatalf("script CSP sources=%v, want %q", script, test.source)
			}
		})
	}
}

func TestBuildEscapesConfiguredValuesAndDisablesUnknownProvider(t *testing.T) {
	out, ok := Build(config.TrackingConfig{Type: "cloudflare", ID: `" onload="alert(1)`}, "/server/tracking.js")
	if !ok || strings.Contains(out.Tags, `onload="alert`) {
		t.Fatalf("unsafe tracker markup: %+v", out)
	}
	if _, ok := Build(config.TrackingConfig{Type: "unknown"}, "/server/tracking.js"); ok {
		t.Fatal("unknown provider must not render")
	}
	if _, ok := Build(config.TrackingConfig{}, "/server/tracking.js"); ok {
		t.Fatal("disabled tracking must not render")
	}
}
