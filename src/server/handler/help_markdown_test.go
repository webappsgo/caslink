package handler

import (
	"strings"
	"testing"
)

func TestRenderHelpMarkdownRelevelsHeadingOutline(t *testing.T) {
	got := string(renderHelpMarkdown("# Overview\n\n##### Deep detail\n\n### Next section"))
	for _, want := range []string{"<h3>Overview</h3>", "<h4>Deep detail</h4>", "<h3>Next section</h3>"} {
		if !strings.Contains(got, want) {
			t.Errorf("renderHelpMarkdown() = %q, want it to contain %q", got, want)
		}
	}
	if strings.Contains(got, "<h1") || strings.Contains(got, "<h2") {
		t.Fatalf("renderHelpMarkdown() retained a page-level heading: %q", got)
	}
}

func TestRenderHelpMarkdownStartsShallowestHeadingAtH3(t *testing.T) {
	for _, markdown := range []string{"# Read-tool reference", "## Read-tool reference", "### Read-tool reference"} {
		got := string(renderHelpMarkdown(markdown))
		if !strings.Contains(got, "<h3>Read-tool reference</h3>") {
			t.Errorf("renderHelpMarkdown(%q) = %q, want a first h3 heading", markdown, got)
		}
	}
}
