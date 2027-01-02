package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
	"golang.org/x/net/html"
)

// seedAdminUserDomain registers a user and a custom domain owned by them via
// the AdminHandler's own domain service, returning the domain name.
func seedAdminUserDomain(t *testing.T, h *AdminHandler, authService *service.AuthService, name string) string {
	t.Helper()
	user, err := authService.RegisterUser(context.Background(), "domainowner", "owner@caslink.test", "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("RegisterUser failed: %v", err)
	}
	d, err := h.domainService.AddDomain(context.Background(), "user", user.ID, name)
	if err != nil {
		t.Fatalf("AddDomain(%q) failed: %v", name, err)
	}
	return d.Domain
}

// TestConfigDomainsListEmpty renders the admin domain list with no domains.
func TestConfigDomainsListEmpty(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)

	r := httptest.NewRequest(http.MethodGet, "/server/admin/domains", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigDomains(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "No custom domains") {
		t.Errorf("expected empty-state message, got: %s", w.Body.String())
	}
}

// TestConfigDomainsListShowsDomain renders a seeded domain in the table.
func TestConfigDomainsListShowsDomain(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	name := seedAdminUserDomain(t, h, authService, "caslink.test")

	r := httptest.NewRequest(http.MethodGet, "/server/admin/domains", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigDomains(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), name) {
		t.Errorf("expected domain %q in list, got: %s", name, w.Body.String())
	}
	document, err := html.Parse(strings.NewReader(w.Body.String()))
	if err != nil {
		t.Fatalf("parse domain list: %v", err)
	}
	tableWrapper, dataTable, caption, actionsHeader := false, false, false, false
	var captions []string
	walkHTMLNodes(document, func(node *html.Node) {
		if node.Type != html.ElementNode {
			return
		}
		if node.Data == "div" && hasClass(node, "table-wrapper") && nodeAttr(node, "tabindex") == "0" {
			tableWrapper = true
		}
		if node.Data == "table" && hasClass(node, "data-table") {
			dataTable = true
		}
		if node.Data == "caption" {
			text := domainNodeText(node)
			captions = append(captions, text)
			if text == adminDomainText(r, "title") {
				caption = true
			}
		}
		if node.Data == "th" && nodeAttr(node, "scope") == "col" && domainNodeText(node) == "Actions" {
			actionsHeader = true
		}
	})
	if !tableWrapper || !dataTable || !caption || !actionsHeader {
		t.Errorf("domain table conformance: wrapper=%t data_table=%t caption=%t captions=%q actions_header=%t", tableWrapper, dataTable, caption, captions, actionsHeader)
	}
}

func TestConfigDomainsListSanitizesInternalAddressInDomain(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	seedAdminUserDomain(t, h, authService, "10.0.0.1.test")
	request := httptest.NewRequest(http.MethodGet, "/server/admin/domains", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.ConfigDomains(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("domain page status = %d", response.Code)
	}
	if strings.Contains(response.Body.String(), "10.0.0.1") || !strings.Contains(response.Body.String(), "[redacted].test") {
		t.Fatal("domain page did not sanitize the internal address in its public view")
	}
}

func TestConfigDomainDetailOffersSSLRenewal(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	name := seedAdminUserDomain(t, h, authService, "renew.caslink.test")
	r := httptest.NewRequest(http.MethodGet, "/server/admin/domains/"+name, nil)
	r = withChiURLParam(r, "domain", name)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigDomainDetail(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("domain detail status=%d body=%s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	for _, want := range []string{
		`<nav class="breadcrumb" aria-label="Breadcrumb">`,
		`method="post"`, `/domains/` + name + `/suspend`, `/domains/` + name + `/delete`,
		`name="confirm"`, `This cannot be undone.`, `/domains/` + name + `/ssl/renew`, `name="csrf_token"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("domain detail missing %q: %s", want, body)
		}
	}
	if strings.Contains(body, `href="/server/admin/domains/`+name+`/suspend"`) || strings.Contains(body, `href="/server/admin/domains/`+name+`/delete"`) {
		t.Fatal("mutating domain actions are linked with GET")
	}
	localized := httptest.NewRequest(http.MethodGet, "/server/admin/domains/"+name+"?lang=fr", nil)
	localized = withChiURLParam(localized, "domain", name)
	localized.AddCookie(cookie)
	localizedResponse := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.ConfigDomainDetail)).ServeHTTP(localizedResponse, localized)
	if localizedResponse.Code != http.StatusOK || !strings.Contains(localizedResponse.Body.String(), "Domaines personnalisés") || !strings.Contains(localizedResponse.Body.String(), "Forcer le renouvellement SSL") {
		t.Fatalf("French domain detail was not localized: status=%d body=%s", localizedResponse.Code, localizedResponse.Body.String())
	}
}

// TestConfigDomainDetailNotFound renders an error for an unknown domain.
func TestConfigDomainDetailNotFound(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)

	r := httptest.NewRequest(http.MethodGet, "/server/admin/domains/nope.invalid", nil)
	r = withChiURLParam(r, "domain", "nope.invalid")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigDomainDetail(w, r)

	if !strings.Contains(w.Body.String(), "Domain not found") {
		t.Errorf("expected not-found error, got: %s", w.Body.String())
	}
}

// TestConfigDomainSuspendUnsuspend suspends then unsuspends a seeded domain and
// verifies the persisted status transitions and POST-redirect-GET behaviour.
func TestConfigDomainSuspendUnsuspend(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	name := seedAdminUserDomain(t, h, authService, "caslink.test")

	// Suspend.
	r := httptest.NewRequest(http.MethodPost, "/server/admin/domains/"+name+"/suspend", nil)
	r = withChiURLParam(r, "domain", name)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigDomainSuspend(w, r)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("suspend: expected 303, got %d: %s", w.Code, w.Body.String())
	}
	d, err := h.domainService.GetDomainByName(context.Background(), name)
	if err != nil {
		t.Fatalf("GetDomainByName failed: %v", err)
	}
	if !strings.EqualFold(d.Status, "suspended") {
		t.Fatalf("expected status suspended, got %q", d.Status)
	}

	// Unsuspend.
	r = httptest.NewRequest(http.MethodPost, "/server/admin/domains/"+name+"/unsuspend", nil)
	r = withChiURLParam(r, "domain", name)
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.ConfigDomainUnsuspend(w, r)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("unsuspend: expected 303, got %d", w.Code)
	}
	d, err = h.domainService.GetDomainByName(context.Background(), name)
	if err != nil {
		t.Fatalf("GetDomainByName failed: %v", err)
	}
	if strings.EqualFold(d.Status, "suspended") {
		t.Fatalf("expected status not suspended after unsuspend, got %q", d.Status)
	}
}

// TestConfigDomainDelete force-deletes a seeded domain and verifies it is gone.
func TestConfigDomainDelete(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	name := seedAdminUserDomain(t, h, authService, "caslink.test")

	r := httptest.NewRequest(http.MethodPost, "/server/admin/domains/"+name+"/delete", strings.NewReader("confirm=wrong"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withChiURLParam(r, "domain", name)
	r.AddCookie(cookie)
	invalid := httptest.NewRecorder()
	h.ConfigDomainDelete(invalid, r)
	if _, err := h.domainService.GetDomainByName(context.Background(), name); err != nil {
		t.Fatalf("domain was deleted without exact confirmation: %v", err)
	}
	if invalid.Code != http.StatusOK || !strings.Contains(invalid.Body.String(), i18n.Tr(r, "admin_config.invalid_request")) {
		t.Fatalf("invalid confirmation response=%d body=%s", invalid.Code, invalid.Body.String())
	}
	r = httptest.NewRequest(http.MethodPost, "/server/admin/domains/"+name+"/delete", strings.NewReader("confirm="+name))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withChiURLParam(r, "domain", name)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigDomainDelete(w, r)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("delete: expected 303, got %d: %s", w.Code, w.Body.String())
	}
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "done=delete") {
		t.Errorf("expected redirect to list with done=delete, got %q", loc)
	}
	if _, err := h.domainService.GetDomainByName(context.Background(), name); err == nil {
		t.Errorf("expected domain %q to be gone after delete", name)
	}
}
