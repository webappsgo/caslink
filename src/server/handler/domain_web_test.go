package handler

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/tmpl"
	"golang.org/x/net/html"
)

func domainWebRequest(method, path, domain string) *http.Request {
	r := httptest.NewRequest(method, path, nil)
	route := chi.NewRouteContext()
	if domain != "" {
		route.URLParams.Add("domain", domain)
	}
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, route))
}

func TestUserDomainWebPagesAndLifecycle(t *testing.T) {
	h, _, _, user := newDomainTestHandler(t)
	renderer, err := tmpl.New()
	if err != nil {
		t.Fatal(err)
	}
	h.SetPageRenderer(renderer, config.DefaultConfig())

	list := withUser(domainWebRequest(http.MethodGet, "/users/domains", ""), user)
	listResponse := httptest.NewRecorder()
	h.UserDomainsPage(listResponse, list)
	if listResponse.Code != http.StatusOK || !strings.Contains(listResponse.Body.String(), "Custom domains") {
		t.Fatalf("domain list status=%d body=%s", listResponse.Code, listResponse.Body.String())
	}
	assertDomainPageCards(t, listResponse.Body.String())
	localized := withUser(domainWebRequest(http.MethodGet, "/users/domains?lang=fr", ""), user)
	localizedResponse := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.UserDomainsPage)).ServeHTTP(localizedResponse, localized)
	if localizedResponse.Code != http.StatusOK || !strings.Contains(localizedResponse.Body.String(), "Domaines personnalisés") {
		t.Fatalf("French domain page was not translated: status=%d body=%s", localizedResponse.Code, localizedResponse.Body.String())
	}

	add := withUser(domainWebRequest(http.MethodGet, "/users/domains/add", ""), user)
	addResponse := httptest.NewRecorder()
	h.UserDomainAddPage(addResponse, add)
	if addResponse.Code != http.StatusOK || !strings.Contains(addResponse.Body.String(), `name="domain"`) {
		t.Fatalf("domain add page status=%d body=%s", addResponse.Code, addResponse.Body.String())
	}
	assertDomainPageCards(t, addResponse.Body.String())

	form := url.Values{"domain": {"web.caslink.test"}}
	addPost := httptest.NewRequest(http.MethodPost, "/users/domains/add", strings.NewReader(form.Encode()))
	addPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	addPost = withUser(addPost, user)
	addPostResponse := httptest.NewRecorder()
	h.UserDomainAddPage(addPostResponse, addPost)
	if addPostResponse.Code != http.StatusSeeOther || !strings.Contains(addPostResponse.Header().Get("Location"), "web.caslink.test") {
		t.Fatalf("domain add submit status=%d location=%q body=%s", addPostResponse.Code, addPostResponse.Header().Get("Location"), addPostResponse.Body.String())
	}
	sslForm := url.Values{"action": {"configure"}, "challenge": {"dns-01"}, "provider": {"cloudflare"}, "credentials": {"{}"}}
	sslPost := withUser(domainWebRequest(http.MethodPost, "/users/domains/web.caslink.test/ssl", "web.caslink.test"), user)
	sslPost.Body = io.NopCloser(strings.NewReader(sslForm.Encode()))
	sslPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	sslResponse := httptest.NewRecorder()
	h.UserDomainSSLPage(sslResponse, sslPost)
	if sslResponse.Code != http.StatusOK || !strings.Contains(sslResponse.Body.String(), "SSL setup or renewal failed") {
		t.Fatalf("invalid SSL credentials were not rendered safely: status=%d body=%s", sslResponse.Code, sslResponse.Body.String())
	}

	for _, route := range []struct {
		name string
		run  func(http.ResponseWriter, *http.Request)
	}{
		{"detail", h.UserDomainDetailPage}, {"dns", h.UserDomainDNSPage}, {"ssl", h.UserDomainSSLPage}, {"delete", h.UserDomainDeletePage}, {"verify", h.UserDomainVerifyPage},
	} {
		t.Run(route.name, func(t *testing.T) {
			r := withUser(domainWebRequest(http.MethodGet, "/users/domains/web.caslink.test", "web.caslink.test"), user)
			w := httptest.NewRecorder()
			route.run(w, r)
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "web.caslink.test") {
				t.Fatalf("%s page status=%d body=%s", route.name, w.Code, w.Body.String())
			}
			assertDomainPageCards(t, w.Body.String())
		})
	}

	deleteRequest := withUser(domainWebRequest(http.MethodPost, "/users/domains/web.caslink.test/delete", "web.caslink.test"), user)
	deleteResponse := httptest.NewRecorder()
	h.UserDomainDeletePage(deleteResponse, deleteRequest)
	if deleteResponse.Code != http.StatusSeeOther {
		t.Fatalf("delete status=%d body=%s", deleteResponse.Code, deleteResponse.Body.String())
	}
	remaining, err := h.domainService.GetUserDomains(context.Background(), user.ID)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("deleted domain remains: domains=%v err=%v", remaining, err)
	}
}

func assertDomainPageCards(t *testing.T, source string) {
	t.Helper()
	document, err := html.Parse(strings.NewReader(source))
	if err != nil {
		t.Fatalf("parse domain page: %v", err)
	}
	var visit func(*html.Node)
	visit = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "section" && containsHTMLClass(node, "section-card") {
			labelledBy := htmlAttribute(node, "aria-labelledby")
			if labelledBy == "" {
				t.Errorf("domain section card has no aria-labelledby: %s", domainNodeText(node))
			} else if !hasLabelledDomainHeading(node, labelledBy) {
				t.Errorf("domain section card label %q does not identify its heading", labelledBy)
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(document)
}

func hasLabelledDomainHeading(root *html.Node, id string) bool {
	found := false
	var visit func(*html.Node)
	visit = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "h2" && htmlAttribute(node, "id") == id {
			found = true
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(root)
	return found
}

func containsHTMLClass(node *html.Node, class string) bool {
	for _, candidate := range strings.Fields(htmlAttribute(node, "class")) {
		if candidate == class {
			return true
		}
	}
	return false
}

func htmlAttribute(node *html.Node, name string) string {
	for _, attribute := range node.Attr {
		if attribute.Key == name {
			return attribute.Val
		}
	}
	return ""
}

func domainNodeText(node *html.Node) string {
	var builder strings.Builder
	var visit func(*html.Node)
	visit = func(current *html.Node) {
		if current.Type == html.TextNode {
			builder.WriteString(current.Data)
		}
		for child := current.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(node)
	return strings.TrimSpace(builder.String())
}

func TestOrganizationDomainWebPages(t *testing.T) {
	h, orgs, _, user := newDomainTestHandler(t)
	renderer, err := tmpl.New()
	if err != nil {
		t.Fatal(err)
	}
	h.SetPageRenderer(renderer, config.DefaultConfig())
	org, err := orgs.CreateOrganization(context.Background(), user.ID, "Web Domain Org", "web-domain-org")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.domainService.AddDomain(context.Background(), "org", org.ID, "org.caslink.test"); err != nil {
		t.Fatal(err)
	}
	for _, route := range []struct {
		name string
		run  func(http.ResponseWriter, *http.Request)
	}{
		{"list", h.OrgDomainsPage}, {"add", h.OrgDomainAddPage}, {"detail", h.OrgDomainDetailPage}, {"dns", h.OrgDomainDNSPage}, {"ssl", h.OrgDomainSSLPage}, {"delete", h.OrgDomainDeletePage},
	} {
		t.Run(route.name, func(t *testing.T) {
			routeContext := chi.NewRouteContext()
			routeContext.URLParams.Add("slug", "web-domain-org")
			routeContext.URLParams.Add("domain", "org.caslink.test")
			r := httptest.NewRequest(http.MethodGet, "/orgs/web-domain-org/domains", nil)
			r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, routeContext))
			r = withUser(r, user)
			w := httptest.NewRecorder()
			route.run(w, r)
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "org.caslink.test") && route.name != "add" {
				t.Fatalf("organization %s page status=%d body=%s", route.name, w.Code, w.Body.String())
			}
			assertDomainPageCards(t, w.Body.String())
		})
	}
}
