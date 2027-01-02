package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"golang.org/x/net/html"
)

func TestAdminSecurityPolicyEditorPersistsAndResetsPolicy(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)

	pageRequest := httptest.NewRequest(http.MethodGet, "/server/admin/security/policy", nil)
	pageRequest.AddCookie(cookie)
	pageResponse := httptest.NewRecorder()
	h.AdminSecurityPolicy(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), `name="policy"`) || !strings.Contains(pageResponse.Body.String(), `name="csrf_token"`) {
		t.Fatalf("policy editor status=%d body=%s", pageResponse.Code, pageResponse.Body.String())
	}
	pageRoot, err := html.Parse(strings.NewReader(pageResponse.Body.String()))
	if err != nil {
		t.Fatalf("parse policy page: %v", err)
	}
	pageTitleCount, pageCardCount, resetConfirmationCount, resetFormCount, breadcrumbCount := 0, 0, 0, 0, 0
	walkHTMLNodes(pageRoot, func(node *html.Node) {
		if node.Type != html.ElementNode {
			return
		}
		if node.Data == "h1" {
			pageTitleCount++
			for parent := node.Parent; parent != nil; parent = parent.Parent {
				if hasClass(parent, "section-card") {
					t.Errorf("page title is nested inside a section card")
					break
				}
			}
		}
		if node.Data == "nav" && hasClass(node, "breadcrumb") && nodeAttr(node, "aria-label") == i18n.T("en", "nav.breadcrumb") {
			for child := node.FirstChild; child != nil; child = child.NextSibling {
				if child.Type == html.ElementNode && child.Data == "a" && nodeAttr(child, "href") == "/server/admin/security/reports" {
					breadcrumbCount++
				}
			}
		}
		if hasClass(node, "section-card") {
			pageCardCount++
			headings := adminCardHeadings(node)
			if len(headings) != 1 || nodeAttr(node, "aria-labelledby") != nodeAttr(headings[0], "id") {
				t.Errorf("policy card must reference exactly one h2 heading, got %d headings and aria-labelledby=%q", len(headings), nodeAttr(node, "aria-labelledby"))
			}
		}
		if node.Data == "div" && nodeAttr(node, "id") == "security-policy-reset" {
			if hasAttr(node, "popover") {
				resetConfirmationCount++
			}
		}
		if node.Data == "form" && nodeAttr(node, "action") == "/server/admin/security/policy/reset" &&
			strings.EqualFold(nodeAttr(node, "method"), http.MethodPost) && hasNamedInput(node, "csrf_token") {
			resetFormCount++
		}
	})
	if pageTitleCount != 1 || pageCardCount != 1 || resetConfirmationCount != 1 || resetFormCount != 1 || breadcrumbCount != 1 {
		t.Fatalf("policy page structure: h1=%d cards=%d reset_popovers=%d reset_post_csrf_forms=%d breadcrumbs=%d", pageTitleCount, pageCardCount, resetConfirmationCount, resetFormCount, breadcrumbCount)
	}

	policy := "## Coordinated disclosure\nAllow safe testing."
	form := url.Values{"csrf_token": {"csrf-test"}, "policy": {policy}}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/security/policy", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.AdminSecurityPolicySave(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("save status=%d body=%s", response.Code, response.Body.String())
	}
	stored, found, err := st.GetConfigValue("web.security.policy")
	if err != nil || !found || stored != policy {
		t.Fatalf("stored policy=%q found=%v err=%v", stored, found, err)
	}
	if contents, err := os.ReadFile(filepath.Join(h.configDir, "server.yml")); err != nil || !strings.Contains(string(contents), "Coordinated disclosure") || !strings.Contains(string(contents), "Allow safe testing.") {
		t.Fatalf("server.yml does not contain the saved policy: err=%v", err)
	}

	reset := httptest.NewRequest(http.MethodPost, "/server/admin/security/policy/reset", strings.NewReader(url.Values{"csrf_token": {"csrf-test"}}.Encode()))
	reset.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reset.AddCookie(cookie)
	resetResponse := httptest.NewRecorder()
	h.AdminSecurityPolicyReset(resetResponse, reset)
	if resetResponse.Code != http.StatusSeeOther {
		t.Fatalf("reset status=%d body=%s", resetResponse.Code, resetResponse.Body.String())
	}
	stored, found, err = st.GetConfigValue("web.security.policy")
	if err != nil || !found || stored != "" {
		t.Fatalf("reset policy=%q found=%v err=%v", stored, found, err)
	}
}

func TestAPIServerSecurityPolicySupportsReadReplaceAndReset(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	call := func(method, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, "/api/v1/server/admin/security/policy", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		h.APIServerSecurityPolicy(response, request)
		return response
	}
	initial := call(http.MethodGet, "")
	if initial.Code != http.StatusOK || !strings.Contains(initial.Body.String(), `"is_default": true`) {
		t.Fatalf("initial policy response=%d %s", initial.Code, initial.Body.String())
	}
	replacement := `{"policy":"## Scope\nSafe testing only."}`
	updated := call(http.MethodPut, replacement)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), "Safe testing only.") || strings.Contains(updated.Body.String(), `"is_default": true`) {
		t.Fatalf("updated policy response=%d %s", updated.Code, updated.Body.String())
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Policy    string `json:"policy"`
			IsDefault bool   `json:"is_default"`
		} `json:"data"`
	}
	if err := json.Unmarshal(updated.Body.Bytes(), &envelope); err != nil || !envelope.OK || envelope.Data.IsDefault || envelope.Data.Policy != "## Scope\nSafe testing only." {
		t.Fatalf("updated policy envelope=%+v err=%v", envelope, err)
	}
	reset := call(http.MethodDelete, "")
	if reset.Code != http.StatusOK || !strings.Contains(reset.Body.String(), `"is_default": true`) || !strings.Contains(reset.Body.String(), i18n.T("en", "security.scope")) {
		t.Fatalf("reset policy response=%d %s", reset.Code, reset.Body.String())
	}
}

func TestPublicSecurityPolicyExpandsPlaceholdersAndSanitizesMarkdown(t *testing.T) {
	h := newPagesTestHandler(t)
	h.cfg.Server.Branding.Title = "Caslink Test"
	h.cfg.Server.FQDN = "example.com"
	h.cfg.Server.Domains = []string{"example.com"}
	st := newSchemaTestStore(t)
	h.SetSecurityStorage(st, []byte("public-security-policy-test-secret"))
	policy := "## Contact\n{app_name} at {fqdn}.\n\n<script>alert(1)</script>\n\n[researcher link](https://outside.example/report)"
	if err := st.SetConfigValue("web.security.policy", policy, "test"); err != nil {
		t.Fatal(err)
	}

	page := httptest.NewRecorder()
	h.SecurityPolicy(page, httptest.NewRequest(http.MethodGet, "https://example.com/server/security/policy", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Caslink Test at example.com.") {
		t.Fatalf("public policy page status=%d body=%s", page.Code, page.Body.String())
	}
	if strings.Contains(page.Body.String(), "<script>") || strings.Contains(page.Body.String(), "href=\"https://outside.example/report\"") {
		t.Fatalf("public policy page retained unsafe markup or external link: %s", page.Body.String())
	}

	api := httptest.NewRecorder()
	h.APISecurityPolicy(api, httptest.NewRequest(http.MethodGet, "https://example.com/api/v1/server/security/policy", nil))
	if api.Code != http.StatusOK || !strings.Contains(api.Body.String(), "Caslink Test at example.com.") || strings.Contains(api.Body.String(), "{app_name}") || strings.Contains(api.Body.String(), "{fqdn}") {
		t.Fatalf("public policy API status=%d body=%s", api.Code, api.Body.String())
	}

	h.cfg.Server.Domains = []string{"example.com", "links.example.net"}
	if err := st.SetConfigValue("web.security.policy", "", "test"); err != nil {
		t.Fatal(err)
	}
	defaultPage := httptest.NewRecorder()
	h.SecurityPolicy(defaultPage, httptest.NewRequest(http.MethodGet, "https://example.com/server/security/policy", nil))
	if defaultPage.Code != http.StatusOK || !strings.Contains(defaultPage.Body.String(), "example.com") || !strings.Contains(defaultPage.Body.String(), "links.example.net") {
		t.Fatalf("default policy page omitted configured hosts: status=%d body=%s", defaultPage.Code, defaultPage.Body.String())
	}
}

func TestSecurityPolicyHostsIncludeOnlyPublishedOverlayAddresses(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Domains = []string{"example.com", "links.example.net"}
	request := httptest.NewRequest(http.MethodGet, "https://example.com/server/security/policy", nil)
	cfg.Server.Tor.Expose = true
	cfg.Server.I2P.Expose = false
	hosts := securityPolicyHosts(cfg, request, "service.onion", "service.i2p")
	joined := strings.Join(hosts, ",")
	for _, host := range []string{"example.com", "links.example.net", "service.onion"} {
		if !strings.Contains(joined, host) {
			t.Errorf("published policy hosts %q omit %q", joined, host)
		}
	}
	if strings.Contains(joined, "service.i2p") {
		t.Fatalf("policy included an unpublished I2P address: %q", joined)
	}
}
