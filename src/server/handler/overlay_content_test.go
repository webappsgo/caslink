package handler

import (
	"strings"
	"testing"
)

func TestOverlaySafeOperatorHTMLRemovesExternalLinksAndImages(t *testing.T) {
	input := `<p><a href="https://example.com">Clearnet link<img src="https://cdn.example/nested.png" alt="nested"></a> <a href="/server/help">Local link</a><img src="https://cdn.example/image.png" alt="remote"><img src="/static/local.png" alt="local"></p>`
	got := overlaySafeOperatorHTML(input, "exampleonion.onion")
	for _, expected := range []string{"Clearnet link", `href="/server/help"`, `src="/static/local.png"`} {
		if !strings.Contains(got, expected) {
			t.Errorf("overlay-safe content %q does not contain %q", got, expected)
		}
	}
	for _, forbidden := range []string{`href="https://example.com"`, `src="https://cdn.example/image.png"`, `src="https://cdn.example/nested.png"`} {
		if strings.Contains(got, forbidden) {
			t.Errorf("overlay-safe content %q still contains %q", got, forbidden)
		}
	}
}

func TestOverlaySafeOperatorHTMLAllowsSameOverlayHost(t *testing.T) {
	got := overlaySafeOperatorHTML(`<a href="http://exampleonion.onion/about">About</a><img src="http://exampleonion.onion/logo.png">`, "exampleonion.onion")
	if !strings.Contains(got, `href="http://exampleonion.onion/about"`) || !strings.Contains(got, `src="http://exampleonion.onion/logo.png"`) {
		t.Fatalf("same-overlay links and media were removed: %q", got)
	}
}

func TestExternalLinksAsTextPreservesLocalLinks(t *testing.T) {
	got := externalLinksAsText(`<p><a href="https://outside.example/report"><strong>Report</strong> issue</a> <a href="/server/security">Security</a> <a href="https://example.test/about">About</a></p>`, "example.test")
	for _, expected := range []string{"Report issue", `href="/server/security"`, `href="https://example.test/about"`} {
		if !strings.Contains(got, expected) {
			t.Errorf("policy content %q does not contain %q", got, expected)
		}
	}
	if strings.Contains(got, "outside.example") || strings.Contains(got, "<strong>") {
		t.Fatalf("external link was not reduced to plain text: %q", got)
	}
}
