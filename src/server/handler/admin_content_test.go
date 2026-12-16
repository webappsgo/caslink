package handler

import (
	"html/template"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/common/i18n"
)

func TestConformAdminContentMakesTableWrappersFocusable(t *testing.T) {
	content := template.HTML(`<section><h2>Existing wrapper</h2><div class="table-wrapper"><table><thead><tr><th>Value</th></tr></thead><tbody><tr><td>one</td></tr></tbody></table></div></section><section><h2>Missing wrapper</h2><table><thead><tr><th>Value</th></tr></thead><tbody><tr><td>two</td></tr></tbody></table></section>`)
	page := string(conformAdminContent(content, httptest.NewRequest(http.MethodGet, "/server/admin/test", nil), "Test", "", ""))
	if strings.Count(page, `class="table-wrapper" tabindex="0"`) != 2 {
		t.Fatalf("table wrappers are not all keyboard-focusable: %s", page)
	}
}

func TestConformAdminContentAddsPageHeaderAndLabelledCard(t *testing.T) {
	content := template.HTML(`<nav class="breadcrumb"><a href="/server/admin">Dashboard</a></nav><h1>Settings</h1><p>Manage the setting.</p><form method="post"><button>Save</button></form>`)
	page := string(conformAdminContent(content, httptest.NewRequest(http.MethodGet, "/server/admin/settings", nil), "Settings", "", ""))
	headerStart := strings.Index(page, `<header class="page-header">`)
	breadcrumb := strings.Index(page, `class="breadcrumb"`)
	title := strings.Index(page, `class="page-title"`)
	card := strings.Index(page, `<section class="section-card" aria-labelledby="admin-page-details">`)
	if headerStart < 0 || breadcrumb < headerStart || title < breadcrumb || card < title {
		t.Fatalf("admin content shell order is invalid: %s", page)
	}
	if !strings.Contains(page, `<h2 id="admin-page-details">Details</h2>`) || !strings.Contains(page, `name="csrf_token"`) {
		t.Fatalf("admin content card or CSRF protection is missing: %s", page)
	}
}

func TestConformAdminContentKeepsBreadcrumbBeforeSynthesizedTitle(t *testing.T) {
	content := template.HTML(`<nav class="breadcrumb"><a href="/server/admin">Dashboard</a></nav><p>Manage the setting.</p>`)
	page := string(conformAdminContent(content, httptest.NewRequest(http.MethodGet, "/server/admin/settings", nil), "Settings", "", ""))
	headerStart := strings.Index(page, `<header class="page-header">`)
	breadcrumb := strings.Index(page, `class="breadcrumb"`)
	title := strings.Index(page, `class="page-title"`)
	if headerStart < 0 || breadcrumb < headerStart || title < breadcrumb {
		t.Fatalf("breadcrumb does not precede the synthesized title in the page header: %s", page)
	}
}

func TestConformAdminContentPreservesExistingSectionCard(t *testing.T) {
	content := template.HTML(`<h1>Settings</h1><section class="section-card" aria-labelledby="settings-title"><h2 id="settings-title">Settings group</h2><p>Content</p></section>`)
	page := string(conformAdminContent(content, httptest.NewRequest(http.MethodGet, "/server/admin/settings", nil), "Settings", "", ""))
	if strings.Count(page, `class="section-card"`) != 1 || strings.Contains(page, `admin-page-details`) {
		t.Fatalf("admin conformance wrapped an existing section card: %s", page)
	}
}

func TestAdminLayoutPlacesFlashAndErrorInLabelledCards(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/settings?lang=fr", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	content := template.HTML(`<h1 class="page-title">Settings</h1><section class="section-card" aria-labelledby="settings-title"><h2 id="settings-title">Settings details</h2><p>Configuration</p></section>`)
	i18n.LanguageMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.adminLayout(w, r, "Settings", "/settings", content, "Saved", "Rejected")
	})).ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	body := response.Body.String()
	for _, want := range []string{
		`class="section-card" aria-labelledby="admin-flash-title"`,
		`<h2 id="admin-flash-title">Statut</h2>`,
		`class="alert alert-success" role="status"`,
		`class="section-card" aria-labelledby="admin-error-title"`,
		`<h2 id="admin-error-title">Erreur</h2>`,
		`class="alert alert-error" role="alert"`,
		"Saved",
		"Rejected",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("admin layout missing %q", want)
		}
	}
	pageTitle := strings.Index(body, `<h1 class="page-title">Settings</h1>`)
	flashHeading := strings.Index(body, `<h2 id="admin-flash-title">Statut</h2>`)
	errorHeading := strings.Index(body, `<h2 id="admin-error-title">Erreur</h2>`)
	contentHeading := strings.Index(body, `<h2 id="settings-title">Settings details</h2>`)
	if pageTitle < 0 || flashHeading <= pageTitle || errorHeading <= flashHeading || contentHeading <= errorHeading {
		t.Fatalf("admin feedback headings do not follow the page title and precede page content: %s", body)
	}
}

func TestConformAdminContentNormalizesLegacyCards(t *testing.T) {
	content := template.HTML(`<h1>Backup</h1><div class="card"><h2>Existing card</h2><p>Details</p></div><form class="card" method="post"><h2>Form card</h2><input name="value"></form><div class="card"><p>Unheaded content</p></div>`)
	page := string(conformAdminContent(content, httptest.NewRequest(http.MethodGet, "/server/admin/backup", nil), "Backup", "", ""))
	if strings.Contains(page, `class="card"`) || strings.Contains(page, `<form class="section-card"`) {
		t.Fatalf("legacy cards were not converted to semantic section cards: %s", page)
	}
	for _, want := range []string{`<section class="section-card" aria-labelledby="admin-card-heading-1">`, `<h2 id="admin-card-heading-1">Existing card</h2>`, `<section class="section-card" aria-labelledby="admin-card-heading-2">`, `<h2 id="admin-card-heading-2">Form card</h2>`, `<h2 id="admin-card-heading-3">Details</h2>`, `name="csrf_token"`} {
		if !strings.Contains(page, want) {
			t.Errorf("normalized admin card output is missing %q: %s", want, page)
		}
	}
}
