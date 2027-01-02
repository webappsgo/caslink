//go:build e2e

package e2e

import (
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"golang.org/x/net/html"
)

type conformancePage struct {
	name   string
	path   string
	client *http.Client
}

func TestPageConformanceAllRegisteredPages(t *testing.T) {
	publicClient := &http.Client{Timeout: 15 * time.Second}
	publicRoutes := []string{
		"/", "/server/about", "/server/help", "/server/help/mcp", "/server/privacy", "/server/terms",
		"/server/security", "/server/security/policy", "/server/security/thanks",
		"/server/dpo", "/server/federation", "/server/auth/login", "/server/auth/passkey", "/server/auth/register",
		"/server/auth/password/forgot", "/server/preferences", "/server/preferences/sync", "/server/contact",
		"/server/docs/graphql", "/server/docs/swagger",
	}
	pages := make([]conformancePage, 0, 100)
	for _, route := range publicRoutes {
		pages = append(pages, conformancePage{name: "public", path: route, client: publicClient})
	}
	var registryPages []string
	for _, hub := range []string{"/server/help", "/server/preferences"} {
		body := conformanceFetchPage(t, publicClient, hub)
		for _, route := range conformanceHubPages(t, body) {
			registryPages = append(registryPages, route)
		}
	}

	user := testUser(t)
	for _, route := range registryPages {
		pages = append(pages, conformancePage{name: "registry", path: route, client: publicClient})
	}
	var userRoutes []string
	for _, route := range []string{
		"/users", "/users/dashboard", "/users/profile", "/users/settings", "/users/settings/notifications", "/users/tokens", "/users/security",
		"/users/security/password", "/users/security/sessions", "/users/security/2fa", "/users/security/passkeys",
		"/users/security/recovery", "/users/urls/bulk", "/users/domains", "/users/domains/add", "/users/billing", "/users/notifications", "/orgs", "/orgs/new",
		"/users/settings/privacy",
	} {
		userRoutes = append(userRoutes, route)
		pages = append(pages, conformancePage{name: "user", path: route, client: user.client})
	}
	adminDomainDetail := "/server/" + adminPath() + "/domains/" + conformanceCreateUserDomain(t, user.client)
	orgSlug := conformanceCreateOrg(t, user.client)
	for _, suffix := range []string{"", "/settings", "/tokens", "/members", "/members/invite", "/security/audit", "/domains", "/domains/add"} {
		route := "/orgs/" + orgSlug + suffix
		userRoutes = append(userRoutes, route)
		pages = append(pages, conformancePage{name: "organization", path: route, client: user.client})
	}

	adminClient := conformanceAdminClient(t)
	adminUsername := testAdminUsername(t)
	adminModerationUserDetail := conformanceAdminModerationUserDetailRoute(t, adminClient, user.username)
	adminRoutes := []string{
		"", adminUsername + "/profile", adminUsername + "/profile/security", adminUsername + "/preferences", adminUsername + "/notifications", adminUsername + "/notifications/preferences",
		"settings", "url", "notifications", "branding", "privacy", "tracking", "network", "security", "security/settings", "security/policy", "security/allowlist",
		"announcements", "footer", "federation", "admins", "pages", "pages/contact",
		"pages/about", "pages/privacy", "pages/terms", "pages/help", "ssl", "scheduler",
		"email", "email/templates", "logs", "logs/audit", "logs/security", "database", "backup", "maintenance", "updates", "info", "metrics", "security/auth",
		"security/auth/oidc", "security/auth/oidc/new", "security/auth/ldap", "security/auth/ldap/new", "security/auth/saml", "security/auth/saml/new", "security/tokens", "security/ratelimit",
		"security/firewall", "security/blocked-ips", "security/allowlist", "security/locked-accounts", "security/keypair",
		"security/reports", "security/thanks", "compliance", "compliance/breaches", "web", "web/security",
		"web/robots", "web/well-known", "network/tor", "network/i2p", "network/geoip", "network/blocklists", "domains", "users",
		"users/invites", "moderation/users", "moderation/orgs", "moderation/orgs/new", "nodes", "nodes/add", "nodes/settings",
		"users/roles", "billing", "billing/plans", "billing/providers", "billing/invoices", "billing/tax-rates", "billing/webhooks",
		"billing/accounts", "billing/credit-notes", "billing/reports", "billing/payment-attempts/unknown", "billing/audit",
	}
	var adminPagePaths []string
	for _, route := range adminRoutes {
		path := "/server/" + adminPath()
		if route != "" {
			path += "/" + route
		}
		adminPagePaths = append(adminPagePaths, path)
		pages = append(pages, conformancePage{name: "admin", path: path, client: adminClient})
	}
	adminPagePaths = append(adminPagePaths, adminModerationUserDetail, adminDomainDetail, "/server/"+adminPath()+"/orgs/"+orgSlug+"/security/audit")
	pages = append(pages,
		conformancePage{name: "admin-moderation-user-detail", path: adminModerationUserDetail, client: adminClient},
		conformancePage{name: "admin-domain-detail", path: adminDomainDetail, client: adminClient},
		conformancePage{name: "admin-organization-audit", path: "/server/" + adminPath() + "/orgs/" + orgSlug + "/security/audit", client: adminClient},
	)
	for _, route := range []struct {
		name string
		path string
	}{
		{name: "admin-moderation-organization-detail", path: "/server/" + adminPath() + "/moderation/orgs/" + orgSlug},
	} {
		adminPagePaths = append(adminPagePaths, route.path)
		pages = append(pages, conformancePage{name: route.name, path: route.path, client: adminClient})
	}

	for _, page := range pages {
		page := page
		t.Run(page.name+strings.ReplaceAll(page.path, "/", "_"), func(t *testing.T) {
			body := conformanceFetchPage(t, page.client, page.path)
			assertPageHTMLConformance(t, page.path, body)
		})
	}
	for _, page := range pages {
		page := page
		for _, language := range i18n.SupportedLanguages() {
			language := language
			t.Run("locale/"+page.name+strings.ReplaceAll(page.path, "/", "_")+"/"+language, func(t *testing.T) {
				localizedRoute := conformanceRouteLanguage(page.path, language)
				body := conformanceFetchPage(t, page.client, localizedRoute)
				assertPageHTMLConformance(t, localizedRoute, body)
				assertPageDocumentLanguage(t, localizedRoute, body, language)
			})
		}
	}

	for _, testCase := range []struct {
		route  string
		status int
	}{
		{route: "/unknown-e2e-page-conformance", status: http.StatusNotFound},
		{route: "/debug/error500", status: http.StatusInternalServerError},
	} {
		body := conformanceFetchStatusPage(t, publicClient, testCase.route, testCase.status)
		assertPageHTMLConformance(t, testCase.route, body)
		for _, language := range i18n.SupportedLanguages() {
			localizedRoute := conformanceRouteLanguage(testCase.route, language)
			t.Run("locale/error_"+strings.TrimPrefix(testCase.route, "/")+"/"+language, func(t *testing.T) {
				body := conformanceFetchStatusPage(t, publicClient, localizedRoute, testCase.status)
				assertPageHTMLConformance(t, localizedRoute, body)
				assertPageDocumentLanguage(t, localizedRoute, body, language)
			})
		}
	}
	t.Run("browser", func(t *testing.T) {
		layoutScenarios := make([]pageLayoutScenario, 0, len(pages)+3)
		for _, page := range pages {
			layoutScenarios = append(layoutScenarios, pageLayoutScenario{path: page.path, client: page.client, status: http.StatusOK})
		}
		operatorToken := conformanceOperatorToken(t)
		layoutScenarios = append(layoutScenarios,
			pageLayoutScenario{path: "/unknown-e2e-page-conformance", client: publicClient, status: http.StatusNotFound},
			pageLayoutScenario{path: "/debug/error500", client: publicClient, status: http.StatusInternalServerError, bearer: operatorToken},
			pageLayoutScenario{path: "/debug/components", client: publicClient, status: http.StatusOK, bearer: operatorToken, gallery: true},
		)
		for _, scenario := range append([]pageLayoutScenario(nil), layoutScenarios...) {
			scenario.path = conformanceRouteLanguage(scenario.path, "ar")
			scenario.direction = "rtl"
			layoutScenarios = append(layoutScenarios, scenario)
		}
		runPageLayoutConformance(t, layoutScenarios)
		crawlInternalPages(t, adminClient, adminPagePaths)
		crawlInternalPages(t, user.client, userRoutes)
		// This also checks that local navigation targets emitted by the public page
		// tree resolve, rather than leaving dead routes in rendered HTML.
		crawlInternalPages(t, publicClient, publicRoutes)
	})
}

func conformanceAdminModerationUserDetailRoute(t *testing.T, client *http.Client, username string) string {
	t.Helper()
	path := "/server/" + adminPath() + "/moderation/users?q=" + url.QueryEscape(username)
	document := conformanceFetchPage(t, client, path)
	root, err := html.Parse(strings.NewReader(document))
	if err != nil {
		t.Fatalf("parse admin moderation user list: %v", err)
	}
	prefix := "/server/" + adminPath() + "/moderation/users/"
	var detail string
	walkHTML(root, func(node *html.Node) {
		if node.Type != html.ElementNode || node.Data != "a" {
			return
		}
		href := attr(node, "href")
		if !strings.HasPrefix(href, prefix) {
			return
		}
		suffix := strings.TrimPrefix(href, prefix)
		if _, err := strconv.ParseInt(suffix, 10, 64); err == nil {
			detail = href
		}
	})
	if detail == "" {
		t.Fatalf("admin moderation user list did not link a detail page for %q", username)
	}
	return detail
}

func conformanceCreateUserDomain(t *testing.T, client *http.Client) string {
	t.Helper()
	page := conformanceFetchPage(t, client, "/users/domains/add")
	domain := fmt.Sprintf("pagecheck-%d.example.com", time.Now().UnixNano())
	formClient := *client
	formClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := postSameOriginForm(t, &formClient, "/users/domains/add", url.Values{
		"csrf_token": {conformanceFormToken(t, page)},
		"domain":     {domain},
	})
	if err != nil {
		t.Fatalf("create domain for admin page conformance: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != "/users/domains/"+domain {
		t.Fatalf("domain setup status=%d location=%q, want redirect to owned domain", response.StatusCode, response.Header.Get("Location"))
	}
	return domain
}

func conformanceAdminClient(t *testing.T) *http.Client {
	t.Helper()
	adminUsername := testAdminUsername(t)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar, Timeout: 15 * time.Second}
	loginPath := "/server/auth/login"
	page := conformanceFetchPage(t, client, loginPath)
	token := conformanceFormToken(t, page)
	response, err := postSameOriginForm(t, client, loginPath, url.Values{
		"csrf_token": {token}, "identifier": {adminUsername}, "password": {testAdminPassword},
	})
	if err != nil {
		t.Fatalf("admin conformance login: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("admin conformance login status = %d", response.StatusCode)
	}
	wantPath := "/server/" + adminPath()
	if response.Request.URL.Path != wantPath {
		t.Fatalf("admin conformance login ended at %s, want %s", response.Request.URL.Path, wantPath)
	}
	return client
}

func conformanceCreateOrg(t *testing.T, client *http.Client) string {
	t.Helper()
	page := conformanceFetchPage(t, client, "/orgs/new")
	token := csrfToken(t, page)
	slug := fmt.Sprintf("pagecheck-%d", time.Now().UnixNano())
	response, err := client.PostForm(baseURL(t)+"/orgs/new", url.Values{
		"csrf_token": {token}, "name": {"Page Conformance Organization"}, "slug": {slug},
	})
	if err != nil {
		t.Fatalf("create organization for page conformance: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("organization conformance setup status = %d", response.StatusCode)
	}
	return slug
}

func conformanceFetchPage(t *testing.T, client *http.Client, route string) string {
	t.Helper()
	response, err := client.Get(baseURL(t) + route)
	if err != nil {
		t.Fatalf("GET %s: %v", route, err)
	}
	body, readErr := io.ReadAll(response.Body)
	response.Body.Close()
	if readErr != nil {
		t.Fatalf("read %s: %v", route, readErr)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("GET %s ended at %s with status = %d: %s", route, response.Request.URL, response.StatusCode, strings.TrimSpace(string(body)))
	}
	if !strings.Contains(response.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("GET %s content type = %q, want HTML", route, response.Header.Get("Content-Type"))
	}
	return string(body)
}

func conformanceRouteLanguage(route, language string) string {
	parsed, err := url.Parse(route)
	if err != nil {
		return route
	}
	query := parsed.Query()
	query.Set("lang", language)
	parsed.RawQuery = query.Encode()
	return parsed.RequestURI()
}

func assertPageDocumentLanguage(t *testing.T, route, source, expected string) {
	t.Helper()
	root, err := html.Parse(strings.NewReader(source))
	if err != nil {
		t.Fatalf("parse %s: %v", route, err)
	}
	actual := ""
	walkHTML(root, func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "html" {
			actual = attr(node, "lang")
		}
	})
	if actual != expected {
		t.Errorf("%s rendered html lang=%q, want %q", route, actual, expected)
	}
}

func conformanceFetchStatusPage(t *testing.T, client *http.Client, route string, status int) string {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, baseURL(t)+route, nil)
	if err != nil {
		t.Fatalf("build GET %s: %v", route, err)
	}
	if strings.HasPrefix(route, "/debug/error500") {
		request.Header.Set("Authorization", "Bearer "+conformanceOperatorToken(t))
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("GET %s: %v", route, err)
	}
	body, readErr := io.ReadAll(response.Body)
	response.Body.Close()
	if readErr != nil {
		t.Fatalf("read %s: %v", route, readErr)
	}
	if response.StatusCode != status {
		t.Fatalf("GET %s status = %d, want %d", route, response.StatusCode, status)
	}
	if !strings.Contains(response.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("GET %s content type = %q, want HTML", route, response.Header.Get("Content-Type"))
	}
	return string(body)
}

func conformanceOperatorToken(t *testing.T) string {
	t.Helper()
	configDir := os.Getenv("E2E_CONFIG_DIR")
	if configDir == "" {
		t.Fatal("E2E_CONFIG_DIR is required for the operator-protected debug error route")
	}
	token, ok, err := config.GetSecretValue(configDir, "server.operator_token")
	if err != nil || !ok || token == "" {
		t.Fatalf("read isolated E2E operator token: present=%t error=%v", ok, err)
	}
	return token
}

func conformanceFormToken(t *testing.T, source string) string {
	t.Helper()
	root, err := html.Parse(strings.NewReader(source))
	if err != nil {
		t.Fatal(err)
	}
	token := ""
	walkHTML(root, func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "input" && attr(node, "type") == "hidden" && attr(node, "name") == "csrf_token" {
			token = attr(node, "value")
		}
	})
	if token == "" {
		t.Fatal("login page did not contain a csrf_token hidden field")
	}
	return token
}

func conformanceHubPages(t *testing.T, source string) []string {
	t.Helper()
	root, err := html.Parse(strings.NewReader(source))
	if err != nil {
		t.Fatal(err)
	}
	var routes []string
	walkHTML(root, func(node *html.Node) {
		if node.Data != "a" || !classContains(node, "hub-link") {
			return
		}
		if route := attr(node, "href"); route != "" {
			routes = append(routes, route)
		}
	})
	return routes
}

func assertPageHTMLConformance(t *testing.T, route, source string) {
	t.Helper()
	root, err := html.Parse(strings.NewReader(source))
	if err != nil {
		t.Fatalf("parse %s: %v", route, err)
	}
	isServerPage := strings.HasPrefix(route, "/server/")
	mainCount, h1Count := 0, 0
	pageTitleCount, mainLandmarkCount := 0, 0
	documentTypeCount, titleCount, charsetCount, viewportCount := 0, 0, 0, 0
	documentLanguage := ""
	pageTitleText := ""
	var cardHeadings []*html.Node
	var pageHeadings []*html.Node
	var formControls []*html.Node
	var labels []*html.Node
	var tables []*html.Node
	var sharedHeaders []*html.Node
	var adminHeaders []*html.Node
	var adminSidebars []*html.Node
	var focusables []*html.Node
	var sectionCards []*html.Node
	var forms []*html.Node
	walkHTML(root, func(node *html.Node) {
		if node.Type == html.DoctypeNode && strings.EqualFold(node.Data, "html") {
			documentTypeCount++
		}
		if node.Type == html.ElementNode && node.Data == "html" {
			documentLanguage = attr(node, "lang")
		}
		if node.Type == html.ElementNode && node.Data == "title" && strings.TrimSpace(textContent(node)) != "" {
			titleCount++
		}
		if node.Type == html.ElementNode && node.Data == "meta" {
			if strings.EqualFold(attr(node, "charset"), "utf-8") {
				charsetCount++
			}
			if strings.EqualFold(attr(node, "name"), "viewport") && strings.Contains(attr(node, "content"), "width=device-width") {
				viewportCount++
			}
		}
		if node.Type != html.ElementNode {
			return
		}
		if isServerPage && hasAncestorTag(node, "main") && len(node.Data) == 2 && node.Data[0] == 'h' && node.Data[1] >= '1' && node.Data[1] <= '6' {
			pageHeadings = append(pageHeadings, node)
		}
		if classContains(node, "section-card") {
			sectionCards = append(sectionCards, node)
		}
		if node.Data == "form" {
			forms = append(forms, node)
		}
		switch node.Data {
		case "main":
			mainCount++
			if attr(node, "id") == "main-content" {
				mainLandmarkCount++
			}
		case "h1":
			h1Count++
			if classContains(node, "page-title") {
				pageTitleCount++
				pageTitleText = strings.TrimSpace(textContent(node))
			}
		case "h2":
			if isServerPage && hasAncestorTag(node, "main") && !hasAncestorClass(node, "section-card") {
				t.Errorf("%s has a bare h2 outside a .section-card", route)
			}
			if isServerPage && hasAncestorTag(node, "main") && hasAncestorClass(node, "section-card") {
				cardHeadings = append(cardHeadings, node)
			}
		case "h3":
			if isServerPage && hasAncestorTag(node, "main") && !hasAncestorClass(node, "section-card") && !hasAncestorClass(node, "panel") {
				t.Errorf("%s has an h3 outside a .section-card", route)
			}
		case "label":
			labels = append(labels, node)
		case "table":
			tables = append(tables, node)
		case "header":
			if classContains(node, "site-header") {
				sharedHeaders = append(sharedHeaders, node)
			}
		}
		if node.Data == "header" && classContains(node, "topbar") {
			adminHeaders = append(adminHeaders, node)
		}
		if node.Data == "nav" && classContains(node, "sidebar") {
			adminSidebars = append(adminSidebars, node)
		}
		for _, attribute := range node.Attr {
			name := strings.ToLower(attribute.Key)
			if name == "style" || strings.HasPrefix(name, "on") {
				t.Errorf("%s has prohibited %s attribute on <%s>", route, name, node.Data)
			}
		}
		if node.Data == "style" {
			t.Errorf("%s contains a <style> element", route)
		}
		if node.Data == "script" && attr(node, "src") == "" && strings.TrimSpace(textContent(node)) != "" && attr(node, "type") != "application/ld+json" {
			t.Errorf("%s contains executable inline script", route)
		}
		if node.Data == "img" {
			if _, ok := hasAttr(node, "alt"); !ok {
				t.Errorf("%s has an <img> without alt", route)
			}
		}
		switch node.Data {
		case "input":
			typ := strings.ToLower(attr(node, "type"))
			if typ != "hidden" && typ != "submit" && typ != "button" && typ != "reset" && typ != "image" {
				formControls = append(formControls, node)
			}
		case "select", "textarea":
			formControls = append(formControls, node)
		}
		if isFocusable(node) && !insideClosedOrHidden(node) {
			focusables = append(focusables, node)
		}
	})
	for _, heading := range cardHeadings {
		if pageTitleText != "" && strings.TrimSpace(textContent(heading)) == pageTitleText {
			t.Errorf("%s repeats its page title inside a .section-card", route)
		}
	}
	previousHeadingLevel := 0
	previousHeadingText := ""
	for _, heading := range pageHeadings {
		level := int(heading.Data[1] - '0')
		if previousHeadingLevel != 0 && level > previousHeadingLevel+1 {
			t.Errorf("%s skips heading level from h%d %q to h%d %q", route, previousHeadingLevel, previousHeadingText, level, strings.TrimSpace(textContent(heading)))
		}
		previousHeadingLevel = level
		previousHeadingText = strings.TrimSpace(textContent(heading))
	}
	for _, form := range forms {
		if countPrimaryButtons(form) > 1 {
			t.Errorf("%s form has more than one primary button", route)
		}
	}
	if documentTypeCount != 1 || documentLanguage == "" || titleCount != 1 || charsetCount != 1 || viewportCount != 1 {
		t.Errorf("%s document shell has doctype=%d lang=%q title=%d UTF-8 charset=%d viewport=%d; want one of each and a non-empty language", route, documentTypeCount, documentLanguage, titleCount, charsetCount, viewportCount)
	}
	if mainCount != 1 {
		t.Errorf("%s has %d <main> elements, want exactly one", route, mainCount)
	}
	if h1Count != 1 {
		t.Errorf("%s has %d <h1> elements, want exactly one", route, h1Count)
	}
	if pageTitleCount != 1 {
		t.Errorf("%s has %d h1.page-title elements, want exactly one", route, pageTitleCount)
	}
	for _, card := range sectionCards {
		headingCount := countCardHeadings(card)
		if headingCount != 1 {
			t.Errorf("%s <%s.section-card> aria-labelledby=%q aria-label=%q children=%s has %d h2 headings, want exactly one", route, card.Data, attr(card, "aria-labelledby"), attr(card, "aria-label"), cardChildSummary(card), headingCount)
		}
		if isServerPage {
			if !sectionCardLabelMatchesHeading(card) {
				t.Errorf("%s <%s.section-card> aria-labelledby=%q does not reference its h2 heading", route, card.Data, attr(card, "aria-labelledby"))
			}
			if ancestor := ancestorWithClass(card, "section-card"); ancestor != nil {
				t.Errorf("%s contains a nested .section-card: inner aria-labelledby=%q children=%s; ancestor aria-labelledby=%q children=%s; ancestor HTML=%s", route, attr(card, "aria-labelledby"), cardChildSummary(card), attr(ancestor, "aria-labelledby"), cardChildSummary(ancestor), renderHTMLNode(ancestor))
			}
		}
	}
	if mainLandmarkCount != 1 {
		t.Errorf("%s has %d main#main-content landmarks, want exactly one", route, mainLandmarkCount)
	}
	secondSkipTarget := "#navigation"
	if isAdminPage(route) {
		secondSkipTarget = "#admin-navigation"
	}
	if len(focusables) < 2 || !isSkipLink(focusables[0], "#main-content") || !isSkipLink(focusables[1], secondSkipTarget) {
		t.Errorf("%s does not begin with the two required skip links", route)
	}
	if isAdminPage(route) {
		if len(sharedHeaders) != 0 {
			t.Errorf("%s admin page rendered %d public .site-header elements", route, len(sharedHeaders))
		}
		if len(adminHeaders) != 1 {
			t.Errorf("%s has %d admin headers, want exactly one", route, len(adminHeaders))
		}
		if len(adminSidebars) != 1 || attr(adminSidebars[0], "id") != "admin-navigation" || attr(adminSidebars[0], "aria-label") == "" {
			t.Errorf("%s must have one labelled admin sidebar navigation", route)
		}
		if !hasElementWithID(root, "footer", "") {
			t.Errorf("%s admin page has no footer landmark", route)
		}
	} else {
		if len(sharedHeaders) != 1 {
			t.Errorf("%s has %d shared .site-header elements, want exactly one", route, len(sharedHeaders))
		} else {
			assertSharedHeaderConformance(t, route, sharedHeaders[0])
		}
	}
	if route == "/server/help" || route == "/server/preferences" {
		if countBreadcrumbs(root) != 0 {
			t.Errorf("%s hub must not render a breadcrumb", route)
		}
	} else if strings.HasPrefix(route, "/server/help/") || strings.HasPrefix(route, "/server/preferences/") {
		hub := "/server/help"
		if strings.HasPrefix(route, "/server/preferences/") {
			hub = "/server/preferences"
		}
		if countBreadcrumbs(root) != 1 || !hasBreadcrumbTarget(root, hub) || !breadcrumbPrecedesPageTitle(root) {
			t.Errorf("%s must render one breadcrumb link to %s before its page title (count=%d target=%t ordered=%t)", route, hub, countBreadcrumbs(root), hasBreadcrumbTarget(root, hub), breadcrumbPrecedesPageTitle(root))
		}
	}
	for _, control := range formControls {
		if !hasVisibleLabel(control, labels) {
			t.Errorf("%s form control <%s id=%q name=%q> has no visible label", route, control.Data, attr(control, "id"), attr(control, "name"))
		}
	}
	walkHTML(root, func(node *html.Node) {
		if node.Type != html.ElementNode || node.Data != "form" || strings.ToUpper(attr(node, "method")) != http.MethodPost {
			return
		}
		if !hasNamedInput(node, "csrf_token") {
			t.Errorf("%s POST form to %q has no csrf_token field", route, attr(node, "action"))
		}
	})
	for _, table := range tables {
		if !hasDescendant(table, "thead") || !hasAncestorClass(table, "table-wrapper") {
			t.Errorf("%s table must have a <thead> and sit inside .table-wrapper", route)
		}
	}
}

func renderHTMLNode(node *html.Node) string {
	var rendered strings.Builder
	if err := html.Render(&rendered, node); err != nil {
		return "<render error>"
	}
	return rendered.String()
}

func countPrimaryButtons(root *html.Node) int {
	count := 0
	var visit func(*html.Node)
	visit = func(node *html.Node) {
		if node != root && classContains(node, "section-card") {
			return
		}
		if node.Type == html.ElementNode && node.Data == "button" && classContains(node, "btn-primary") {
			count++
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(root)
	return count
}

func isAdminPage(route string) bool {
	parsed, err := url.Parse(route)
	if err != nil {
		return false
	}
	root := "/server/" + adminPath()
	return parsed.Path == root || strings.HasPrefix(parsed.Path, root+"/")
}

func hasElementWithID(root *html.Node, tag, id string) bool {
	found := false
	walkHTML(root, func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == tag && (id == "" || attr(node, "id") == id) {
			found = true
		}
	})
	return found
}

func countBreadcrumbs(root *html.Node) int {
	count := 0
	walkHTML(root, func(node *html.Node) {
		if node.Type == html.ElementNode && classContains(node, "breadcrumb") {
			count++
		}
	})
	return count
}

func hasBreadcrumbTarget(root *html.Node, target string) bool {
	found := false
	walkHTML(root, func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "a" && classContains(node.Parent, "breadcrumb") && attr(node, "href") == target {
			found = true
		}
	})
	return found
}

func breadcrumbPrecedesPageTitle(root *html.Node) bool {
	var breadcrumb, pageTitle *html.Node
	walkHTML(root, func(node *html.Node) {
		if node.Type != html.ElementNode {
			return
		}
		if breadcrumb == nil && classContains(node, "breadcrumb") {
			breadcrumb = node
		}
		if node.Data == "h1" && classContains(node, "page-title") {
			pageTitle = node
		}
	})
	return breadcrumb != nil && pageTitle != nil && elementPrecedes(root, breadcrumb, pageTitle)
}

func elementPrecedes(root, first, second *html.Node) bool {
	seenFirst := false
	precedes := false
	walkHTML(root, func(node *html.Node) {
		if node == first {
			seenFirst = true
		}
		if node == second && seenFirst {
			precedes = true
		}
	})
	return precedes
}

func TestBreadcrumbPrecedesPageTitle(t *testing.T) {
	for _, test := range []struct {
		name string
		html string
		want bool
	}{
		{name: "breadcrumb before title", html: `<header class="page-header"><nav class="breadcrumb"><a href="/server/help">Help</a></nav><h1 class="page-title">MCP</h1></header>`, want: true},
		{name: "breadcrumb after title", html: `<header class="page-header"><h1 class="page-title">MCP</h1><nav class="breadcrumb"><a href="/server/help">Help</a></nav></header>`},
		{name: "breadcrumb in earlier container", html: `<nav class="breadcrumb"><a href="/server/help">Help</a></nav><header class="page-header"><h1 class="page-title">MCP</h1></header>`, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root, err := html.Parse(strings.NewReader(test.html))
			if err != nil {
				t.Fatal(err)
			}
			if got := breadcrumbPrecedesPageTitle(root); got != test.want {
				t.Fatalf("breadcrumb order conformance = %t, want %t", got, test.want)
			}
		})
	}
}

func assertSharedHeaderConformance(t *testing.T, route string, header *html.Node) {
	t.Helper()
	var brand, nav, menu, actions *html.Node
	for child := header.FirstChild; child != nil; child = child.NextSibling {
		if child.Type != html.ElementNode {
			continue
		}
		switch {
		case child.Data == "a" && (classContains(child, "site-brand") || classContains(child, "nav-brand")):
			brand = child
		case child.Data == "nav" && classContains(child, "nav-links"):
			nav = child
		case child.Data == "label" && classContains(child, "nav-toggle"):
			menu = child
		case classContains(child, "site-header-actions"):
			actions = child
		default:
			t.Errorf("%s shared header contains disallowed <%s class=%q>", route, child.Data, attr(child, "class"))
		}
	}
	if brand == nil || attr(brand, "href") != "/" || strings.TrimSpace(textContent(brand)) == "" {
		t.Errorf("%s shared header lacks one application brand link to /", route)
	}
	if nav == nil || menu == nil || actions == nil {
		t.Errorf("%s shared header must contain nav-links, a no-JS menu label, and site-header-actions", route)
	}
	if brand != nil && nav != nil && menu != nil && actions != nil && !(precedes(header, brand, nav) && precedes(header, nav, menu) && precedes(header, menu, actions)) {
		t.Errorf("%s shared header elements are not in AI.md order", route)
	}
}

func countCardHeadings(card *html.Node) int {
	count := 0
	var visit func(*html.Node)
	visit = func(node *html.Node) {
		if node != card && classContains(node, "section-card") {
			return
		}
		if node.Type == html.ElementNode && node.Data == "h2" {
			count++
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(card)
	return count
}

func sectionCardLabelMatchesHeading(card *html.Node) bool {
	labelID := attr(card, "aria-labelledby")
	if labelID == "" {
		return false
	}
	matched := false
	var visit func(*html.Node)
	visit = func(node *html.Node) {
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			if child.Type == html.ElementNode && classContains(child, "section-card") {
				continue
			}
			if child.Type == html.ElementNode && child.Data == "h2" && attr(child, "id") == labelID {
				matched = true
			}
			visit(child)
		}
	}
	visit(card)
	return matched
}

func TestSectionCardRequiresItsHeadingAsAccessibleLabel(t *testing.T) {
	for _, test := range []struct {
		name string
		html string
		want bool
	}{
		{name: "label references card heading", html: `<section class="section-card" aria-labelledby="details-title"><h2 id="details-title">Details</h2></section>`, want: true},
		{name: "missing label", html: `<section class="section-card"><h2 id="details-title">Details</h2></section>`},
		{name: "label references another element", html: `<section class="section-card" aria-labelledby="details-title"><h2 id="other-title">Details</h2></section>`},
		{name: "label references nested card heading", html: `<section class="section-card" aria-labelledby="details-title"><section class="section-card"><h2 id="details-title">Details</h2></section></section>`},
	} {
		t.Run(test.name, func(t *testing.T) {
			root, err := html.Parse(strings.NewReader(test.html))
			if err != nil {
				t.Fatal(err)
			}
			var card *html.Node
			walkHTML(root, func(node *html.Node) {
				if card == nil && node.Type == html.ElementNode && classContains(node, "section-card") {
					card = node
				}
			})
			if card == nil {
				t.Fatal("test fixture has no section card")
			}
			if got := sectionCardLabelMatchesHeading(card); got != test.want {
				t.Fatalf("section card label match = %t, want %t", got, test.want)
			}
		})
	}
}

func cardChildSummary(card *html.Node) string {
	var children []string
	for child := card.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode {
			children = append(children, child.Data+"."+strings.ReplaceAll(attr(child, "class"), " ", "."))
		}
	}
	return strings.Join(children, ",")
}

func walkHTML(root *html.Node, visit func(*html.Node)) {
	if root == nil {
		return
	}
	visit(root)
	for child := root.FirstChild; child != nil; child = child.NextSibling {
		walkHTML(child, visit)
	}
}

func hasVisibleLabel(control *html.Node, labels []*html.Node) bool {
	id := attr(control, "id")
	if id != "" {
		for _, label := range labels {
			if attr(label, "for") == id && strings.TrimSpace(textContent(label)) != "" {
				return true
			}
		}
	}
	for parent := control.Parent; parent != nil; parent = parent.Parent {
		if parent.Data == "label" && strings.TrimSpace(textContent(parent)) != "" {
			return true
		}
	}
	return false
}

func hasNamedInput(root *html.Node, name string) bool {
	found := false
	walkHTML(root, func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "input" && attr(node, "type") == "hidden" && attr(node, "name") == name {
			found = true
		}
	})
	return found
}

func hasDescendant(root *html.Node, tag string) bool {
	found := false
	walkHTML(root, func(node *html.Node) {
		if node != root && node.Type == html.ElementNode && node.Data == tag {
			found = true
		}
	})
	return found
}

func ancestorWithClass(node *html.Node, class string) *html.Node {
	for parent := node.Parent; parent != nil; parent = parent.Parent {
		if classContains(parent, class) {
			return parent
		}
	}
	return nil
}

func hasAncestorClass(node *html.Node, class string) bool {
	return ancestorWithClass(node, class) != nil
}

func hasAncestorTag(node *html.Node, tag string) bool {
	for parent := node.Parent; parent != nil; parent = parent.Parent {
		if parent.Type == html.ElementNode && parent.Data == tag {
			return true
		}
	}
	return false
}

func insideClosedOrHidden(node *html.Node) bool {
	for parent := node; parent != nil; parent = parent.Parent {
		if _, hidden := hasAttr(parent, "hidden"); hidden {
			return true
		}
		if parent.Data == "dialog" {
			if _, open := hasAttr(parent, "open"); !open {
				return true
			}
		}
	}
	return false
}

func isFocusable(node *html.Node) bool {
	if node.Type != html.ElementNode {
		return false
	}
	switch node.Data {
	case "a":
		return attr(node, "href") != ""
	case "button", "select", "textarea":
		return true
	case "input":
		typ := strings.ToLower(attr(node, "type"))
		return typ != "hidden" && typ != "button" && typ != "submit" && typ != "reset" && typ != "image"
	default:
		_, tabindex := hasAttr(node, "tabindex")
		return tabindex
	}
}

func isSkipLink(node *html.Node, target string) bool {
	return node != nil && node.Data == "a" && classContains(node, "skip-link") && attr(node, "href") == target
}

func precedes(parent, first, second *html.Node) bool {
	seen := false
	for child := parent.FirstChild; child != nil; child = child.NextSibling {
		if child == first {
			seen = true
		}
		if child == second {
			return seen
		}
	}
	return false
}

func classContains(node *html.Node, class string) bool {
	for _, candidate := range strings.Fields(attr(node, "class")) {
		if candidate == class {
			return true
		}
	}
	return false
}

func attr(node *html.Node, name string) string {
	value, _ := hasAttr(node, name)
	return value
}

func hasAttr(node *html.Node, name string) (string, bool) {
	if node == nil {
		return "", false
	}
	for _, attribute := range node.Attr {
		if strings.EqualFold(attribute.Key, name) {
			return attribute.Val, true
		}
	}
	return "", false
}

func textContent(node *html.Node) string {
	var content strings.Builder
	walkHTML(node, func(child *html.Node) {
		if child.Type == html.TextNode {
			content.WriteString(child.Data)
		}
	})
	return content.String()
}
