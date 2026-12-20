package tmpl

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTemplateAssetIncludesBasePathAndBuildStamp(t *testing.T) {
	if got, want := TemplateAsset("/project", "1.2.3-abc123", "css/common.css"), "/project/static/css/common.css?v=1.2.3-abc123"; got != want {
		t.Fatalf("TemplateAsset() = %q, want %q", got, want)
	}
	if got, want := TemplateAsset("", "", "/static/js/app.js"), "/static/js/app.js"; got != want {
		t.Fatalf("TemplateAsset() without build stamp = %q, want %q", got, want)
	}
}

func TestRenderUsesAssetHelperForStampedStaticAssets(t *testing.T) {
	renderer, err := New()
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	response := httptest.NewRecorder()
	renderer.Render(response, "template/page/error.tmpl", struct {
		Data
		Code                      int
		Title                     string
		Message                   string
		Maintenance               any
		MissingMaintenanceContact bool
	}{
		Data: Data{BaseURL: "/project", AppName: "Caslink", BuildStamp: "1.2.3-abc123", Lang: "en", Direction: "ltr", Theme: "dark"},
		Code: 404, Title: "Not Found", Message: "Missing",
	})
	if response.Code != 200 {
		t.Fatalf("Render() status = %d, want 200", response.Code)
	}
	if !strings.Contains(response.Body.String(), `href="/project/static/css/common.css?v=1.2.3-abc123"`) {
		t.Fatalf("rendered page missing stamped, base-path-aware asset URL: %s", response.Body.String())
	}
	for _, expected := range []string{
		`<meta name="application-name" content="Caslink">`,
		`<meta name="build-stamp" content="1.2.3-abc123">`,
		`<link rel="manifest" href="/project/manifest.json">`,
	} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("rendered page missing PWA metadata %q", expected)
		}
	}
	if strings.Contains(response.Body.String(), `name="offline-variant"`) {
		t.Fatal("page without an eligible offline variant rendered the offline-variant metadata")
	}
	response = httptest.NewRecorder()
	renderer.Render(response, "template/page/error.tmpl", struct {
		Data
		Code                      int
		Title                     string
		Message                   string
		Maintenance               any
		MissingMaintenanceContact bool
	}{
		Data: Data{AppName: "Caslink", OfflineVariant: "dark.en.0123456789abcdef", Lang: "en", Direction: "ltr", Theme: "dark"},
		Code: 404, Title: "Not Found", Message: "Missing",
	})
	if !strings.Contains(response.Body.String(), `<meta name="offline-variant" content="dark.en.0123456789abcdef">`) {
		t.Fatal("eligible public page did not render its offline variant metadata")
	}
}
