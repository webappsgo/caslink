package routecontract

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestParseTemplateUsesNamedColumnsAndExpandsRoutes(t *testing.T) {
	markdown := strings.Join([]string{
		"## Routes",
		"",
		"| Notes | Path | Methods |",
		"|-------|------|---------|",
		"| Alias | `/api/{api_version}/server/healthz` | GET/HEAD |",
		"| Registry prefix | `/server/{admin_path}/*` | ALL |",
		"| Metrics | `/api/{api_version}/metrics` | GET |",
		"| Metrics child | `/metrics[/{service}]` | GET |",
		"",
		"Example table, illustrative example:",
		"",
		"| Method | Route |",
		"|--------|-------|",
		"| GET | `/api/{api_version}/{resource}` |",
		"",
		"```go",
		"| Method | Path |",
		"|--------|------|",
		"| GET | `/not/a/route` |",
		"```",
	}, "\n")
	routes, err := ParseTemplate(markdown, Options{APIVersion: "v3", AdminPath: "admin", InternalPrefixes: []string{"/api/v3/server/admin/"}})
	if err != nil {
		t.Fatal(err)
	}
	want := []Route{
		{Method: "GET", Path: "/api/v3/metrics", Class: Internal, Auth: "service"},
		{Method: "GET", Path: "/api/v3/server/healthz", Class: API, Auth: "none", Listed: true},
		{Method: "HEAD", Path: "/api/v3/server/healthz", Class: API, Auth: "none", Listed: true},
		{Method: "GET", Path: "/metrics", Class: Internal, Auth: "service"},
		{Method: "GET", Path: "/metrics/{service}", Class: Internal, Auth: "service"},
		{Method: "ALL", Path: "/server/admin/*", Class: Page, Prefix: true, Auth: "none"},
	}
	if !reflect.DeepEqual(routes, want) {
		t.Fatalf("ParseTemplate() = %#v, want %#v", routes, want)
	}
}

func TestParseTemplateReadsAdminFeatureAPIInventory(t *testing.T) {
	markdown := strings.Join([]string{
		"### Admin - Server (`/api/{api_version}/server/{admin_path}`)",
		"",
		"| Endpoint | Method | Description |",
		"|----------|--------|-------------|",
		"| `/api/{api_version}/server/{admin_path}/network` | GET | Network overview |",
		"| `/api/{api_version}/server/{admin_path}/network` | PATCH | Update network settings |",
	}, "\n")
	routes, err := ParseTemplate(markdown, Options{APIVersion: "v1", AdminPath: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	want := []Route{
		{Method: "GET", Path: "/api/v1/server/admin/network", Class: API, Auth: "operator"},
		{Method: "PATCH", Path: "/api/v1/server/admin/network", Class: API, Auth: "operator"},
	}
	if !reflect.DeepEqual(routes, want) {
		t.Fatalf("ParseTemplate() = %#v, want %#v", routes, want)
	}
}

func TestParseTemplateReadsPublicAuthAPIInventoryAndMountConditions(t *testing.T) {
	markdown := strings.Join([]string{
		"## API Routes",
		"### Auth (`/api/{api_version}/server/auth/`)",
		"",
		"| Endpoint | Method | Description |",
		"|----------|--------|-------------|",
		"| `/api/{api_version}/server/auth/oidc/{provider}` | GET | Begin OIDC login |",
		"| `/api/{api_version}/server/auth/ldap` | GET | List LDAP providers |",
		"| `/api/{api_version}/server/auth/ldap/{provider}` | POST | Authenticate LDAP login |",
		"| `/api/{api_version}/server/auth/ldap/{provider}/exchange` | POST | Exchange LDAP onboarding request |",
	}, "\n")
	options := Options{APIVersion: "v1", EnabledOptional: map[string]bool{"server.auth.oidc.enabled": true, "server.auth.ldap.enabled": true}}
	routes, err := ParseTemplate(markdown, options)
	if err != nil {
		t.Fatal(err)
	}
	want := []Route{
		{Method: "GET", Path: "/api/v1/server/auth/ldap", Class: API, Auth: "none", Listed: true, Optional: true, Condition: "server.auth.ldap.enabled"},
		{Method: "POST", Path: "/api/v1/server/auth/ldap/{provider}", Class: API, Auth: "none", Listed: true, Optional: true, Condition: "server.auth.ldap.enabled"},
		{Method: "POST", Path: "/api/v1/server/auth/ldap/{provider}/exchange", Class: API, Auth: "none", Listed: true, Optional: true, Condition: "server.auth.ldap.enabled"},
		{Method: "GET", Path: "/api/v1/server/auth/oidc/{provider}", Class: API, Auth: "none", Listed: true, Optional: true, Condition: "server.auth.oidc.enabled"},
	}
	if !reflect.DeepEqual(routes, want) {
		t.Fatalf("ParseTemplate() = %#v, want %#v", routes, want)
	}
	filtered, err := ParseTemplate(markdown, Options{APIVersion: "v1", EnabledOptional: map[string]bool{}})
	if err != nil || len(filtered) != 0 {
		t.Fatalf("disabled provider API routes = %#v, %v; want none", filtered, err)
	}
}

func TestParseTemplateReadsPageAndWebActionInventories(t *testing.T) {
	markdown := strings.Join([]string{
		"## Web Routes",
		"### Admin pages",
		"",
		"| Path | Description |",
		"|------|-------------|",
		"| `/server/{admin_path}/settings` | Settings page |",
		"| `/api/{api_version}/example` | Requires an explicit API method |",
		"",
		"#### Admin web actions (HTML, no JavaScript)",
		"",
		"| Web action | Form fields | Paired API route |",
		"|------------|-------------|------------------|",
		"| `POST /server/{admin_path}/settings` | settings | `PATCH /api/{api_version}/settings` |",
		"",
		"### Illustrative pairing",
		"",
		"| Route | Description |",
		"|-------|-------------|",
		"| `GET /server/{admin_path}/example` | Example only |",
	}, "\n")
	routes, err := ParseTemplate(markdown, Options{APIVersion: "v1", AdminPath: "administration"})
	if err != nil {
		t.Fatal(err)
	}
	want := []Route{
		{Method: "GET", Path: "/server/administration/settings", Class: Page, Auth: "none", RenderedPage: true, InventoryOnly: true},
		{Method: "POST", Path: "/server/administration/settings", Class: Page, Auth: "none"},
	}
	if !reflect.DeepEqual(routes, want) {
		t.Fatalf("ParseTemplate() = %#v, want %#v", routes, want)
	}
}

func TestParseTemplateReadsDetailedWebActionHeader(t *testing.T) {
	markdown := strings.Join([]string{
		"## Web Routes",
		"### Moderation actions",
		"| Web action (form `POST`, then `303` to the detail page) | Form fields | Paired API route | Audit event |",
		"|---|---|---|---|",
		"| `POST /server/{admin_path}/moderation/users/{id}/sessions/revoke` | none | `POST /api/{api_version}/server/{admin_path}/moderation/users/{id}/sessions/revoke` | `user.sessions_revoked` |",
	}, "\n")
	routes, err := ParseTemplate(markdown, Options{APIVersion: "v1", AdminPath: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	want := []Route{{Method: "POST", Path: "/server/admin/moderation/users/{id}/sessions/revoke", Class: Page, Auth: "none"}}
	if !reflect.DeepEqual(routes, want) {
		t.Fatalf("ParseTemplate() = %#v, want %#v", routes, want)
	}
}

func TestParseTemplateReadsSeparateWebActionRoutes(t *testing.T) {
	markdown := strings.Join([]string{
		"## Web Routes",
		"### Security policy actions",
		"| Web action | Form fields | Paired API route |",
		"|---|---|---|",
		"| `POST /server/{admin_path}/security/policy` | `policy` (Markdown, at most 65,536 bytes) | `PUT /api/{api_version}/server/{admin_path}/security/policy` |",
		"| `POST /server/{admin_path}/security/policy/reset` | none | `DELETE /api/{api_version}/server/{admin_path}/security/policy` |",
	}, "\n")
	routes, err := ParseTemplate(markdown, Options{APIVersion: "v1", AdminPath: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]bool, len(routes))
	for _, route := range routes {
		got[route.Method+" "+route.Path] = true
	}
	for _, want := range []string{
		"POST /server/admin/security/policy",
		"POST /server/admin/security/policy/reset",
	} {
		if !got[want] {
			t.Errorf("ParseTemplate() omitted secondary web action %s", want)
		}
	}
}

func TestParseTemplateTreatsWebRouteInventoryAsPagesAndNormalizesExamples(t *testing.T) {
	markdown := strings.Join([]string{
		"## Web Routes",
		"### Public (`/`)",
		"| Path | Description |",
		"|------|-------------|",
		"| `/server/contact?security_id=...` | Contact form |",
		"| `/server/auth/logout` | Logout |",
		"",
		"### Logout actions",
		"| Web action | Form fields | Paired API route |",
		"|------------|-------------|------------------|",
		"| `POST /server/auth/logout` | CSRF token | `POST /api/{api_version}/server/auth/logout` |",
	}, "\n")
	routes, err := ParseTemplate(markdown, Options{})
	if err != nil {
		t.Fatal(err)
	}
	want := []Route{
		{Method: "POST", Path: "/server/auth/logout", Class: Page, Auth: "none"},
		{Method: "GET", Path: "/server/contact", Class: Page, Auth: "none", RenderedPage: true, InventoryOnly: true},
	}
	if !reflect.DeepEqual(routes, want) {
		t.Fatalf("ParseTemplate() = %#v, want %#v", routes, want)
	}
	registered := ExpandGETRoutesWithHEAD([]Route{
		{Method: "GET", Path: "/server/contact", Class: Page},
		{Method: "POST", Path: "/server/auth/logout", Class: Page},
	})
	if err := Compare(routes, registered, nil, []Route{{Method: "GET", Path: "/server/contact", Class: Page}}); err != nil {
		t.Fatalf("methodless page inventory was incorrectly treated as mounted routes: %v", err)
	}
}

func TestAIUsersSessionInventoryIncludesRenderedPage(t *testing.T) {
	contents, err := os.ReadFile("../../../AI.md")
	if err != nil {
		t.Fatal(err)
	}
	routes, err := ParseTemplate(string(contents), Options{
		APIVersion: "v1", AdminPath: "administration",
		ScopeBases: map[string]string{
			"admin": "/api/v1/server/administration/agents",
			"user":  "/api/v1/users/agents",
			"org":   "/api/v1/orgs/{slug}/agents",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range routes {
		if route.Method == "GET" && route.Path == "/users/security/sessions" && route.RenderedPage {
			return
		}
	}
	t.Fatal("AI.md user session inventory does not expose its rendered page route")
}

func TestParseTemplateFiltersBillingPagesWhenFeatureIsDisabled(t *testing.T) {
	markdown := strings.Join([]string{
		"### Required Admin Pages",
		"| Route | Method | Page | Description |",
		"|-------|--------|------|-------------|",
		"| `/server/{admin_path}/billing` | GET | Billing | Plans and provider status (when billing is enabled) |",
	}, "\n")
	routes, err := ParseTemplate(markdown, Options{AdminPath: "administration", EnabledOptional: map[string]bool{"server.features.billing.enabled": false}})
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 0 {
		t.Fatalf("disabled billing page inventory = %#v, want no routes", routes)
	}
}

func TestParseTemplateFiltersOrganizationBillingUntilIDEADefinesIt(t *testing.T) {
	markdown := strings.Join([]string{
		"## Web Routes",
		"### Orgs (`/orgs/`)",
		"| Path | Description |",
		"|------|-------------|",
		"| `/orgs/{slug}/billing` | Billing & subscription (if applicable) |",
	}, "\n")
	options := Options{EnabledOptional: map[string]bool{"organization_billing": false}}
	routes, err := ParseTemplate(markdown, options)
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 0 {
		t.Fatalf("organization billing page without an IDEA billing model = %#v, want no routes", routes)
	}

	options.EnabledOptional["organization_billing"] = true
	routes, err = ParseTemplate(markdown, options)
	if err != nil {
		t.Fatal(err)
	}
	want := []Route{{Method: "GET", Path: "/orgs/{slug}/billing", Class: Page, Auth: "none", Optional: true, Condition: "organization_billing", RenderedPage: true, InventoryOnly: true}}
	if !reflect.DeepEqual(routes, want) {
		t.Fatalf("organization billing page with IDEA billing model = %#v, want %#v", routes, want)
	}
}

func TestClassifyDistinguishesAdminMetricsPageFromMetricsServices(t *testing.T) {
	options := Options{}
	tests := []struct {
		path string
		want Class
	}{
		{path: "/server/administration/metrics", want: Page},
		{path: "/server/metrics", want: Internal},
		{path: "/api/v1/metrics", want: Internal},
		{path: "/metrics/prometheus", want: Internal},
		{path: "/server/debug/pprof", want: Internal},
		{path: "/api/v1/server/debug/pprof", want: Internal},
		{path: "/api/v1/server/tor/control/status", want: Internal},
		{path: "/server/auth/oidc/{provider}/backchannel-logout", want: API},
		{path: "/debugger", want: Page},
	}
	for _, test := range tests {
		t.Run(test.path, func(t *testing.T) {
			if got := Classify(test.path, options); got != test.want {
				t.Fatalf("Classify(%q) = %s, want %s", test.path, got, test.want)
			}
		})
	}
}

func TestDefaultRouteAuthRequiresBearerForMCPRoutes(t *testing.T) {
	options := Options{APIVersion: "v1", AdminPath: "administration"}
	for _, path := range []string{"/api/v1/server/mcp", "/api/mcp", "/mcp"} {
		if got := defaultRouteAuth(path, API, options); got != "Bearer required" {
			t.Errorf("defaultRouteAuth(%q) = %q, want %q", path, got, "Bearer required")
		}
	}
}

func TestParseTemplateAcceptsRedundantEndpointMethodWithExplicitColumn(t *testing.T) {
	markdown := strings.Join([]string{
		"## Avatar API Endpoints",
		"",
		"| Endpoint | Method | Description |",
		"|----------|--------|-------------|",
		"| `GET /api/{api_version}/users/avatar` | GET | Read avatar |",
		"| `POST /api/{api_version}/users/avatar` | POST | Upload avatar |",
	}, "\n")
	routes, err := ParseTemplate(markdown, Options{APIVersion: "v1"})
	if err != nil {
		t.Fatal(err)
	}
	want := []Route{
		{Method: "GET", Path: "/api/v1/users/avatar", Class: API, Auth: "owner", Listed: true},
		{Method: "POST", Path: "/api/v1/users/avatar", Class: API, Auth: "owner", Listed: true},
	}
	if !reflect.DeepEqual(routes, want) {
		t.Fatalf("ParseTemplate() = %#v, want %#v", routes, want)
	}
}

func TestParseTemplateRejectsMismatchedRedundantEndpointMethod(t *testing.T) {
	markdown := strings.Join([]string{
		"| Endpoint | Method | Description |",
		"|----------|--------|-------------|",
		"| `GET /api/{api_version}/users/avatar` | POST | Upload avatar |",
	}, "\n")
	if _, err := ParseTemplate(markdown, Options{APIVersion: "v1"}); err == nil {
		t.Fatal("ParseTemplate() accepted endpoint and method columns that disagree")
	}
}

func TestParseTemplateFiltersOptionalConditions(t *testing.T) {
	markdown := strings.Join([]string{
		"## OPTIONAL health aliases",
		"",
		"| Endpoint | Method | Condition |",
		"|----------|--------|-----------|",
		"| `/healthz` | GET | when server.healthz.root.enabled is true |",
	}, "\n")
	all, err := ParseTemplate(markdown, Options{})
	if err != nil || len(all) != 1 || all[0].Class != Page || !all[0].Optional || all[0].Condition != "server.healthz.root.enabled" {
		t.Fatalf("optional route parse = %#v, %v", all, err)
	}
	filtered, err := ParseTemplate(markdown, Options{EnabledOptional: map[string]bool{}})
	if err != nil || len(filtered) != 0 {
		t.Fatalf("disabled optional route parse = %#v, %v", filtered, err)
	}
	filtered, err = ParseTemplate(markdown, Options{EnabledOptional: map[string]bool{"server.healthz.root.enabled": true}})
	if err != nil || len(filtered) != 1 {
		t.Fatalf("enabled optional route parse = %#v, %v", filtered, err)
	}
}

func TestParseTemplateReadsIDEACapabilityMountConditions(t *testing.T) {
	markdown := strings.Join([]string{
		"#### OPTIONAL: Organization resource routes",
		"",
		"| Endpoint | Method | Condition |",
		"|----------|--------|-----------|",
		"| `/api/{api_version}/orgs/{slug}/repos` | GET | `org_public_repositories` is declared in IDEA.md |",
	}, "\n")
	routes, err := ParseTemplate(markdown, Options{APIVersion: "v1"})
	if err != nil || len(routes) != 1 || routes[0].Condition != "org_public_repositories" || !routes[0].Optional {
		t.Fatalf("IDEA capability route parse = %#v, %v", routes, err)
	}
	filtered, err := ParseTemplate(markdown, Options{APIVersion: "v1", EnabledOptional: map[string]bool{"org_public_repositories": false}})
	if err != nil || len(filtered) != 0 {
		t.Fatalf("undeclared IDEA capability route parse = %#v, %v", filtered, err)
	}
}

func TestParseTemplateMakesIdentityProviderAPIsConditionalOnProviderSettings(t *testing.T) {
	markdown := strings.Join([]string{
		"### Auth (`/api/{api_version}/server/auth/`)",
		"",
		"| Endpoint | Method | Description |",
		"|----------|--------|-------------|",
		"| `/api/{api_version}/server/auth/oidc/{provider}` | GET | Begin OIDC login |",
		"| `/api/{api_version}/server/auth/ldap` | GET | List LDAP providers |",
		"| `/api/{api_version}/server/auth/ldap/{provider}` | POST | LDAP login |",
		"| `/api/{api_version}/server/auth/ldap/{provider}/exchange` | POST | Exchange LDAP onboarding request |",
		"| `/api/{api_version}/server/auth/saml/{provider}/metadata` | GET | SAML metadata |",
	}, "\n")
	routes, err := ParseTemplate(markdown, Options{APIVersion: "v1", EnabledOptional: map[string]bool{
		"server.auth.oidc.enabled": false,
		"server.auth.ldap.enabled": false,
		"server.auth.saml.enabled": false,
	}})
	if err != nil || len(routes) != 0 {
		t.Fatalf("disabled provider APIs = %#v, %v; want no mounted routes", routes, err)
	}
	routes, err = ParseTemplate(markdown, Options{APIVersion: "v1", EnabledOptional: map[string]bool{
		"server.auth.oidc.enabled": true,
		"server.auth.ldap.enabled": true,
		"server.auth.saml.enabled": true,
	}})
	if err != nil || len(routes) != 5 {
		t.Fatalf("enabled provider APIs = %#v, %v; want five mounted routes", routes, err)
	}
	for _, route := range routes {
		if !route.Optional || !strings.HasPrefix(route.Condition, "server.auth.") {
			t.Errorf("provider route lacks its mount condition: %+v", route)
		}
	}
}

func TestParseTemplateMakesExternalAuthPagesConditionalOnProviderSettings(t *testing.T) {
	markdown := strings.Join([]string{
		"## Web Routes",
		"### Auth (`/server/auth/`)",
		"| Path | Description |",
		"|------|-------------|",
		"| `/server/auth/oidc/{provider}` | OIDC login initiation |",
		"| `/server/auth/ldap` | LDAP provider chooser |",
		"| `/server/auth/saml/{provider}` | SP-initiated SAML login |",
		"| `/server/auth/external/username` | First-login username confirmation page |",
	}, "\n")
	disabled := map[string]bool{
		"server.auth.oidc.enabled":     false,
		"server.auth.ldap.enabled":     false,
		"server.auth.saml.enabled":     false,
		"server.auth.external.enabled": false,
	}
	routes, err := ParseTemplate(markdown, Options{EnabledOptional: disabled})
	if err != nil || len(routes) != 0 {
		t.Fatalf("disabled external-auth pages = %#v, %v; want none", routes, err)
	}
	enabled := map[string]bool{
		"server.auth.oidc.enabled":     true,
		"server.auth.ldap.enabled":     true,
		"server.auth.saml.enabled":     true,
		"server.auth.external.enabled": true,
	}
	routes, err = ParseTemplate(markdown, Options{EnabledOptional: enabled})
	if err != nil || len(routes) != 4 {
		t.Fatalf("enabled external-auth pages = %#v, %v; want four", routes, err)
	}
	for _, route := range routes {
		if !route.Optional || route.Class != Page {
			t.Errorf("external-auth page has wrong class or is unconditional: %+v", route)
		}
	}
}

func TestParseTemplateMakesExplicitExternalAuthMethodRoutesConditional(t *testing.T) {
	markdown := strings.Join([]string{
		"### Auth Web Routes",
		"",
		"| Route | Method | Purpose |",
		"|-------|--------|---------|",
		"| `/server/auth/oidc/{provider}/callback` | GET | Complete OIDC browser login |",
		"| `/server/auth/external/username` | POST | Confirm first-login username |",
	}, "\n")
	disabled := map[string]bool{
		"server.auth.oidc.enabled":     false,
		"server.auth.external.enabled": false,
	}
	routes, err := ParseTemplate(markdown, Options{EnabledOptional: disabled})
	if err != nil || len(routes) != 0 {
		t.Fatalf("disabled explicit auth routes = %#v, %v; want none", routes, err)
	}
	enabled := map[string]bool{
		"server.auth.oidc.enabled":     true,
		"server.auth.external.enabled": true,
	}
	routes, err = ParseTemplate(markdown, Options{EnabledOptional: enabled})
	if err != nil || len(routes) != 2 {
		t.Fatalf("enabled explicit auth routes = %#v, %v; want two", routes, err)
	}
	for _, route := range routes {
		if !route.Optional || !strings.HasPrefix(route.Condition, "server.auth.") {
			t.Errorf("explicit auth route lacks its mount condition: %+v", route)
		}
	}
}

func TestExpandPathExpandsAuthenticationProviderKinds(t *testing.T) {
	paths, err := expandPath("/server/{admin_path}/security/auth/{kind}/{provider}", Options{AdminPath: "administration"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"/server/administration/security/auth/oidc/{provider}",
		"/server/administration/security/auth/ldap/{provider}",
		"/server/administration/security/auth/saml/{provider}",
	}
	if !reflect.DeepEqual(paths, want) {
		t.Fatalf("expandPath() = %#v, want %#v", paths, want)
	}
}

func TestParseTemplateFiltersAgentRoutesWhenAgentComponentIsDisabled(t *testing.T) {
	markdown := strings.Join([]string{
		"# PART 33: CLIENT & AGENT",
		"",
		"| Endpoint | Method | Description |",
		"|----------|--------|-------------|",
		"| `/api/{api_version}/server/{admin_path}/agents` | GET | List agents |",
		"| `{base}/register` | POST | Register agent |",
		"| `/api/{api_version}/server/{admin_path}/email/templates` | GET | List templates |",
	}, "\n")
	routes, err := ParseTemplate(markdown, Options{APIVersion: "v1", AdminPath: "admin", ScopeBases: map[string]string{"admin": "/api/v1/server/admin/agents"}, EnabledOptional: map[string]bool{"agent": false}})
	if err != nil {
		t.Fatal(err)
	}
	want := []Route{{Method: "GET", Path: "/api/v1/server/admin/email/templates", Class: API, Auth: "operator", Listed: false}}
	if !reflect.DeepEqual(routes, want) {
		t.Fatalf("ParseTemplate() = %#v, want %#v", routes, want)
	}
}

func TestParseIDEAExpandsBaseAndExtractsMetadata(t *testing.T) {
	idea := `### API routes

- POST {base}/urls: user bearer token; create a short URL; request URL and options, response created URL record
`
	routes, err := ParseIDEA(idea, Options{ScopeBases: map[string]string{"user": "/api/v1/users", "admin": "/api/v1/server/admin"}})
	if err != nil {
		t.Fatal(err)
	}
	want := []Route{
		{Method: "POST", Path: "/api/v1/server/admin/urls", Class: API, Auth: "user bearer token", Listed: true, Purpose: "create a short URL", Summary: "request URL and options, response created URL record"},
		{Method: "POST", Path: "/api/v1/users/urls", Class: API, Auth: "user bearer token", Listed: true, Purpose: "create a short URL", Summary: "request URL and options, response created URL record"},
	}
	if !reflect.DeepEqual(routes, want) {
		t.Fatalf("ParseIDEA() = %#v, want %#v", routes, want)
	}
}

func TestParseIDEAPageRoutesReadsExplicitPageAndActionMethods(t *testing.T) {
	idea := "### Page routes\n\n| Path | Method | Description |\n|------|--------|-------------|\n| `/server/{admin_path}/billing` | GET | Billing administration page |\n| `/server/{admin_path}/billing/plans` | POST | Save billing plans |\n"
	routes, err := ParseIDEAPageRoutes(idea, Options{AdminPath: "administration"})
	if err != nil {
		t.Fatal(err)
	}
	want := []Route{
		{Method: "GET", Path: "/server/administration/billing", Class: Page, Purpose: "Billing administration page", RenderedPage: true},
		{Method: "POST", Path: "/server/administration/billing/plans", Class: Page, Purpose: "Save billing plans"},
	}
	if !reflect.DeepEqual(routes, want) {
		t.Fatalf("ParseIDEAPageRoutes() = %#v, want %#v", routes, want)
	}
}

func TestParseIDEAPageRoutesExcludesAttachments(t *testing.T) {
	idea := "### Page routes\n\n| Path | Method | Description |\n|------|--------|-------------|\n| `/orgs/{slug}/security/audit/export/{id}` | GET | Download a finished audit export (an attachment, not a page) |\n"
	routes, err := ParseIDEAPageRoutes(idea, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 1 || routes[0].RenderedPage {
		t.Fatalf("attachment route metadata = %#v, want one non-page route", routes)
	}
}

func TestParseIDEAPageRoutesConditionOrganizationBillingOnAPIRoute(t *testing.T) {
	page := "### Page routes\n\n| Path | Method | Description |\n|------|--------|-------------|\n| `/orgs/{slug}/billing` | GET | Billing; only when IDEA.md defines organization billing |\n"
	withoutAPI := "### API routes\n\nNo project-defined routes.\n\n"
	routes, err := ParseIDEAPageRoutes(withoutAPI+page, Options{APIVersion: "v1"})
	if err != nil || len(routes) != 0 {
		t.Fatalf("page routes without organization billing API = %#v, err=%v", routes, err)
	}
	withAPI := "### API routes\n\n- GET `/api/{api_version}/orgs/{slug}/billing`: auth: owner; purpose: read organization billing; request/response: returns billing details\n\n"
	routes, err = ParseIDEAPageRoutes(withAPI+page, Options{APIVersion: "v1"})
	if err != nil || len(routes) != 1 || !routes[0].RenderedPage {
		t.Fatalf("page routes with organization billing API = %#v, err=%v", routes, err)
	}
}

func TestParseIDEAPageRoutesRejectsMissingOrImplicitMethods(t *testing.T) {
	if _, err := ParseIDEAPageRoutes("## Business logic\n", Options{}); err == nil {
		t.Fatal("missing Page routes subsection was accepted")
	}
	idea := "### Page routes\n\n| Path | Method | Description |\n|------|--------|-------------|\n| `/example` |  | Example page |\n"
	if _, err := ParseIDEAPageRoutes(idea, Options{}); err == nil {
		t.Fatal("page route without an explicit method was accepted")
	}
}

func TestParseIDEARejectsMissingAndIncompleteInventory(t *testing.T) {
	if _, err := ParseIDEA("## Business logic\n", Options{}); err == nil {
		t.Fatal("missing API routes subsection was accepted")
	}
	if _, err := ParseIDEA("### API routes\n- GET /status: public; get status\n", Options{}); err == nil {
		t.Fatal("entry without request/response summary was accepted")
	}
	if routes, err := ParseIDEA("### API routes\nNo project-defined routes.\n", Options{}); err != nil || len(routes) != 0 {
		t.Fatalf("explicit empty project route inventory = %#v, %v", routes, err)
	}
}

func TestCompareDetectsThreeLegDrift(t *testing.T) {
	contract := []Route{
		{Method: "GET", Path: "/api/v1/urls", Class: API, Auth: "none", Listed: true},
		{Method: "GET", Path: "/server/about", Class: Page},
		{Method: "GET", Path: "/metrics", Class: Internal},
	}
	registered := []Route{
		{Method: "GET", Path: "/api/v1/urls", Class: API},
		{Method: "GET", Path: "/server/about", Class: Page},
		{Method: "GET", Path: "/metrics", Class: Internal},
	}
	registered = ExpandGETRoutesWithHEAD(registered)
	openAPI := []Route{
		{Method: "GET", Path: "/api/v1/urls", Class: API, Listed: true},
		{Method: "HEAD", Path: "/api/v1/urls", Class: API, Listed: true},
	}
	pageRegistry := []Route{{Method: "GET", Path: "/server/about", Class: Page}}
	if err := Compare(contract, registered, openAPI, pageRegistry); err != nil {
		t.Fatalf("matching route contract rejected: %v", err)
	}

	openAPI = append(openAPI, Route{Method: "GET", Path: "/metrics", Class: Internal})
	if err := Compare(contract, registered, openAPI, pageRegistry); err == nil || !strings.Contains(err.Error(), "internal routes must not be published") {
		t.Fatalf("internal OpenAPI route drift error = %v", err)
	}

	registered = append(registered, Route{Method: "POST", Path: "/api/v1/unlisted", Class: API})
	if err := Compare(contract, registered, []Route{
		{Method: "GET", Path: "/api/v1/urls", Class: API, Listed: true},
		{Method: "HEAD", Path: "/api/v1/urls", Class: API, Listed: true},
	}, pageRegistry); err == nil || !strings.Contains(err.Error(), "registered but missing") {
		t.Fatalf("unlisted router route drift error = %v", err)
	}
}

func TestCompareRequiresRegistryOnlyForRoutesThatRenderPages(t *testing.T) {
	redirect := Route{Method: "GET", Path: "/", Class: Page}
	registered := ExpandGETRoutesWithHEAD([]Route{redirect})
	if err := Compare([]Route{redirect}, registered, nil, nil); err != nil {
		t.Fatalf("non-rendering page-class route required registry metadata: %v", err)
	}
	rendered := Route{Method: "GET", Path: "/about", Class: Page, RenderedPage: true}
	if err := Compare([]Route{rendered}, ExpandGETRoutesWithHEAD([]Route{rendered}), nil, nil); err == nil || !strings.Contains(err.Error(), "missing from the page registry") {
		t.Fatalf("rendered page without registry metadata was accepted: %v", err)
	}
}

func TestCompareKeepsOperatorAPIsOutOfOpenAPI(t *testing.T) {
	operatorRoute := Route{Method: "GET", Path: "/api/v1/server/admin/settings", Class: API, Auth: "operator", Listed: false}
	registered := ExpandGETRoutesWithHEAD([]Route{operatorRoute})
	if err := Compare([]Route{operatorRoute}, registered, nil, nil); err != nil {
		t.Fatalf("unlisted operator API was incorrectly required in OpenAPI: %v", err)
	}
	if err := Compare([]Route{operatorRoute}, registered, []Route{operatorRoute}, nil); err == nil || !strings.Contains(err.Error(), "unlisted but unexpectedly present") {
		t.Fatalf("operator API visibility drift error = %v", err)
	}
}

func TestParseIDEAExcludesAdminBearerRoutesFromListedSurfaces(t *testing.T) {
	idea := `### API routes

- GET /api/v1/server/admin/notifications: auth: admin bearer token; purpose: read the caller's notifications; request/response: no body; response notification list
`
	routes, err := ParseIDEA(idea, Options{APIVersion: "v1", AdminPath: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 1 {
		t.Fatalf("ParseIDEA() returned %d routes, want 1", len(routes))
	}
	if routes[0].Listed {
		t.Fatalf("admin bearer route was marked Listed: %+v", routes[0])
	}
}

func TestCompareAcceptsParameterizedRouteForDeclaredConcretePaths(t *testing.T) {
	contract := []Route{
		{Method: "POST", Path: "/api/v1/server/reports/csp", Class: API, Listed: true},
		{Method: "POST", Path: "/api/v1/server/reports/nel", Class: API, Listed: true},
	}
	registered := []Route{{Method: "POST", Path: "/api/v1/server/reports/{name}", Class: API}}
	openAPI := []Route{{Method: "POST", Path: "/api/v1/server/reports/{name}", Class: API, Listed: true}}
	if err := Compare(contract, registered, openAPI, nil); err != nil {
		t.Fatalf("parameterized report route does not satisfy its concrete inventory: %v", err)
	}

	registered = append(registered, Route{Method: "POST", Path: "/api/v1/server/reports/{unknown}/retry", Class: API})
	if err := Compare(contract, registered, openAPI, nil); err == nil || !strings.Contains(err.Error(), "registered but missing") {
		t.Fatalf("undeclared parameterized route drift error = %v", err)
	}
}

func TestCompareRequiresConcretePrefixInventory(t *testing.T) {
	contract := []Route{
		{Method: "ALL", Path: "/server/admin/*", Class: Page, Prefix: true},
		{Method: "GET", Path: "/server/admin/settings", Class: Page},
	}
	registered := []Route{
		{Method: "GET", Path: "/server/admin/settings", Class: Page},
		{Method: "POST", Path: "/server/admin/undeclared", Class: Page},
	}
	registered = ExpandGETRoutesWithHEAD(registered)
	pageRegistry := []Route{
		{Method: "GET", Path: "/server/admin/settings", Class: Page},
		{Method: "POST", Path: "/server/admin/undeclared", Class: Page},
	}
	if err := Compare(contract, registered, nil, pageRegistry); err == nil || !strings.Contains(err.Error(), "missing from AI.md or IDEA.md") {
		t.Fatalf("unlisted route under prefix drift error = %v", err)
	}
}

func TestCompareAllowsConcreteRouteUnderPrefixWhenItMatchesDeclaredParameter(t *testing.T) {
	contract := []Route{
		{Method: "ALL", Path: "/server/admin/*", Class: Page, Prefix: true},
		{Method: "GET", Path: "/server/admin/pages/{page}", Class: Page},
	}
	registered := []Route{{Method: "GET", Path: "/server/admin/pages/contact", Class: Page}}
	registered = ExpandGETRoutesWithHEAD(registered)
	if err := Compare(contract, registered, nil, registered); err != nil {
		t.Fatalf("declared parameterized page was rejected under its prefix: %v", err)
	}
}

func TestParseTemplateRequiresConfiguredPlaceholders(t *testing.T) {
	markdown := "| Method | Path |\n|--------|------|\n| GET | `/api/{api_version}/x` |\n"
	if _, err := ParseTemplate(markdown, Options{}); err == nil {
		t.Fatal("missing API version substitution was accepted")
	}
}

func TestParseTemplateAgainstProjectAI(t *testing.T) {
	_, testFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve route contract test location")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(testFile), "../../.."))
	markdown, err := os.ReadFile(filepath.Join(root, "AI.md"))
	if err != nil {
		t.Fatalf("read project AI.md: %v", err)
	}
	routes, err := ParseTemplate(string(markdown), Options{
		APIVersion: "v1",
		AdminPath:  "administration",
		ScopeBases: map[string]string{
			"admin": "/api/v1/server/administration/agents",
			"user":  "/api/v1/users/agents",
			"org":   "/api/v1/orgs/{slug}/agents",
		},
		EnabledOptional:  map[string]bool{"agent": false},
		InternalPrefixes: []string{"/api/v1/internal/", "/api/internal/", "/internal/", "/tor/control/"},
	})
	if err != nil {
		t.Fatalf("parse project AI.md route tables: %v", err)
	}
	if len(routes) == 0 {
		t.Fatal("AI.md parser returned no route rows")
	}
	for _, route := range routes {
		if looksLikeFilesystemPath(route.Path) {
			t.Errorf("filesystem location %q was parsed as an HTTP route", route.Path)
		}
	}
	for _, required := range []string{
		"POST /api/v1/orgs/{}/members",
		"POST /api/v1/orgs/{}/invites",
		"GET /server/administration/settings",
		"GET /server/about",
		"GET /orgs",
	} {
		found := false
		for _, route := range routes {
			if routeKey(route) == required {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("AI.md route table is missing %s", required)
		}
	}
}

func TestParseTemplateReadsRouteRowsAfterInterveningTable(t *testing.T) {
	markdown := strings.Join([]string{
		"## Cluster API Endpoints",
		"| Endpoint | Method | Description |",
		"|---|---|---|",
		"| `/api/{api_version}/server/{admin_path}/nodes/join` | POST | Join |",
		"",
		"| Web action | Fields | API |",
		"|---|---|---|",
		"| `POST /server/{admin_path}/nodes/add` | label | API |",
		"",
		"| `/api/{api_version}/server/{admin_path}/nodes/leave` | POST | Leave |",
		"| `/api/{api_version}/server/{admin_path}/nodes/{node}` | GET | Detail |",
	}, "\n")
	routes, err := ParseTemplate(markdown, Options{APIVersion: "v1", AdminPath: "admin"})
	if err != nil {
		t.Fatalf("ParseTemplate() error = %v", err)
	}
	got := map[string]bool{}
	for _, route := range routes {
		got[routeKey(route)] = true
	}
	for _, want := range []string{
		"POST /api/v1/server/admin/nodes/leave",
		"GET /api/v1/server/admin/nodes/{}",
	} {
		if !got[want] {
			t.Errorf("ParseTemplate() omitted %s", want)
		}
	}
}

func TestParseTemplateIgnoresRouteShapedRowsOutsideAPISection(t *testing.T) {
	markdown := strings.Join([]string{
		"## User web actions",
		"| Web action | Fields | API route |",
		"|---|---|---|",
		"| `/api/{api_version}/users` | none | POST user action |",
	}, "\n")
	routes, err := ParseTemplate(markdown, Options{APIVersion: "v1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 0 {
		t.Fatalf("ParseTemplate() returned example routes: %#v", routes)
	}
}
