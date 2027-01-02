package swagger

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/routecontract"
)

func TestOperationsShareStableIDsAndExcludeCredentials(t *testing.T) {
	router := chi.NewRouter()
	router.Route("/api/v1", func(api chi.Router) {
		api.Get("/urls/{code}", func(http.ResponseWriter, *http.Request) {})
		api.Patch("/urls/{code}", func(http.ResponseWriter, *http.Request) {})
		api.Get("/users/tokens", func(http.ResponseWriter, *http.Request) {})
		api.Post("/server/administration/config", func(http.ResponseWriter, *http.Request) {})
	})
	operations := Operations(router, "/api/v1", "administration")
	if len(operations) != 3 {
		t.Fatalf("got %d operations, want three non-credential API operations: %+v", len(operations), operations)
	}
	for _, operation := range operations {
		if operation.ID == "getUrlsCode" {
			return
		}
	}
	t.Fatalf("stable camelCase operation ID getUrlsCode missing: %#v", operations)
}

func TestUserTokenCreateOpenAPISchemaDocumentsCanonicalScopes(t *testing.T) {
	schema := operationInputSchema(http.MethodPost, "/users/tokens")
	properties, ok := schema["properties"].(map[string]interface{})
	if !ok {
		t.Fatalf("properties type = %T", schema["properties"])
	}
	scope, ok := properties["scope"].(map[string]interface{})
	if !ok {
		t.Fatalf("scope schema type = %T", properties["scope"])
	}
	if scope["default"] != "global" {
		t.Errorf("scope default = %v, want global", scope["default"])
	}
	enum, ok := scope["enum"].([]string)
	if !ok || strings.Join(enum, ",") != "global,read-write,read" {
		t.Errorf("scope enum = %#v, want global, read-write, read", scope["enum"])
	}
	required, ok := schema["required"].([]string)
	if !ok || len(required) != 1 || required[0] != "name" {
		t.Errorf("required = %#v, want only name", schema["required"])
	}
	spec := generateOpenAPISpec("dev", "/api/v1")
	AddOperations(spec, []Operation{{Method: http.MethodPost, Path: "/users/tokens", InputSchema: schema}})
	paths, _ := spec["paths"].(map[string]interface{})
	path, _ := paths["/users/tokens"].(map[string]interface{})
	post, _ := path["post"].(map[string]interface{})
	if post["requestBody"] == nil {
		t.Fatal("OpenAPI POST /users/tokens has no request body")
	}
	getSchema := operationInputSchema(http.MethodGet, "/users/tokens")
	getProperties, _ := getSchema["properties"].(map[string]interface{})
	if _, exists := getProperties["scope"]; exists {
		t.Error("GET /users/tokens unexpectedly exposes token creation inputs")
	}
}

func TestDomainTargetOpenAPISchemaMatchesCurrentMainNamespaceContract(t *testing.T) {
	schema := operationInputSchema(http.MethodPost, "/users/domains/{domain}/target")
	properties, _ := schema["properties"].(map[string]interface{})
	target, _ := properties["target"].(map[string]interface{})
	required, _ := schema["required"].([]string)
	if schema["additionalProperties"] != false || target["type"] != "object" || target["nullable"] != true || strings.Join(required, ",") != "target" {
		t.Fatalf("domain target request schema = %#v", schema)
	}
	description, _ := target["description"].(string)
	if !strings.Contains(description, "no domain-targetable resource type") {
		t.Fatalf("domain target description = %#v", target["description"])
	}
	targetProperties, _ := target["properties"].(map[string]interface{})
	id, _ := targetProperties["id"].(map[string]interface{})
	if id["type"] != "string" {
		t.Fatalf("target.id schema = %#v, want JSON string per PART 36", id)
	}
}

func TestCustomDomainOpenAPISchemasCoverUserAndOrgRequests(t *testing.T) {
	for _, prefix := range []string{"/users/domains", "/orgs/{slug}/domains"} {
		create := operationInputSchema(http.MethodPost, prefix)
		createProperties, _ := create["properties"].(map[string]interface{})
		createRequired, _ := create["required"].([]string)
		if createProperties["domain"] == nil || strings.Join(createRequired, ",") != "domain" || create["additionalProperties"] != false {
			t.Errorf("%s create request schema = %#v", prefix, create)
		}
		for _, test := range []struct {
			suffix string
			field  string
		}{
			{suffix: "/subdomains", field: "cover_subdomains"},
			{suffix: "/web", field: "web_enabled"},
		} {
			schema := operationInputSchema(http.MethodPost, prefix+"/{domain}"+test.suffix)
			properties, _ := schema["properties"].(map[string]interface{})
			field, _ := properties[test.field].(map[string]interface{})
			required, _ := schema["required"].([]string)
			if field["type"] != "boolean" || strings.Join(required, ",") != test.field || schema["additionalProperties"] != false {
				t.Errorf("%s request schema = %#v", test.field, schema)
			}
		}
		ssl := operationInputSchema(http.MethodPost, prefix+"/{domain}/ssl")
		sslProperties, _ := ssl["properties"].(map[string]interface{})
		challenge, _ := sslProperties["challenge"].(map[string]interface{})
		credentials, _ := sslProperties["credentials"].(map[string]interface{})
		if challenge["enum"] == nil || credentials["writeOnly"] != true {
			t.Errorf("SSL request schema omits challenge choices or write-only credentials: %#v", ssl)
		}
	}
}

func TestCustomDomainOpenAPIResponseDocumentsPublicTokenAndOmitsSecrets(t *testing.T) {
	response := schemaForModel(domainOperationResponse(http.MethodPost, "/users/domains"))
	if response["type"] != "object" {
		t.Fatalf("domain response schema = %#v", response)
	}
	if !schemaHasProperty(response, "verification_token") {
		t.Fatal("domain response schema omits the public TXT verification token")
	}
	if !schemaHasProperty(response, "dns_instructions") {
		t.Fatal("domain create response schema omits DNS instructions")
	}
	for _, name := range []string{"credentials", "ssl_credentials", "ssl_cert_pem", "ssl_key_pem", "private_key"} {
		if schemaHasProperty(response, name) {
			t.Errorf("domain response schema exposes secret field %q", name)
		}
	}
	description := appendDomainTokenDescription("Create a custom domain.")
	if !strings.Contains(description, "public TXT ownership challenge") {
		t.Fatalf("domain API description does not explain the public verification token: %q", description)
	}
}

func schemaHasProperty(schema map[string]interface{}, name string) bool {
	properties, _ := schema["properties"].(map[string]interface{})
	if _, exists := properties[name]; exists {
		return true
	}
	for _, child := range properties {
		if childSchema, ok := child.(map[string]interface{}); ok && schemaHasProperty(childSchema, name) {
			return true
		}
		if childSchema, ok := child.(map[string]interface{}); ok {
			if items, ok := childSchema["items"].(map[string]interface{}); ok && schemaHasProperty(items, name) {
				return true
			}
		}
	}
	return false
}

func TestAdminMetricsOpenAPISchemaDocumentsLokiFieldsAsWriteOnly(t *testing.T) {
	schema := operationInputSchema(http.MethodPatch, "/server/admin/metrics")
	properties, ok := schema["properties"].(map[string]interface{})
	if !ok || schema["additionalProperties"] != false {
		t.Fatalf("metrics schema = %#v", schema)
	}
	for _, name := range []string{"loki_enabled", "loki_url", "loki_tenant", "loki_environment", "loki_debug", "loki_push_token", "loki_username", "loki_password"} {
		if _, exists := properties[name]; !exists {
			t.Errorf("metrics schema omits %q", name)
		}
	}
	for _, name := range []string{"prometheus_token", "grafana_token", "loki_token", "loki_push_token", "loki_username", "loki_password"} {
		field, _ := properties[name].(map[string]interface{})
		if field["writeOnly"] != true {
			t.Errorf("metrics credential %q is not writeOnly: %#v", name, field)
		}
	}
}

func TestNativeLDAPOpenAPISchemasDescribeCredentialAndExchangeBodies(t *testing.T) {
	login := operationInputSchema(http.MethodPost, "/server/auth/ldap/{provider}")
	loginProperties, _ := login["properties"].(map[string]interface{})
	loginRequired, _ := login["required"].([]string)
	if loginProperties["username"] == nil || loginProperties["password"] == nil || strings.Join(loginRequired, ",") != "username,password" {
		t.Fatalf("LDAP credential login schema = %#v", login)
	}
	exchange := operationInputSchema(http.MethodPost, "/server/auth/ldap/{provider}/exchange")
	exchangeProperties, _ := exchange["properties"].(map[string]interface{})
	exchangeRequired, _ := exchange["required"].([]string)
	requestID, _ := exchangeProperties["request_id"].(map[string]interface{})
	if requestID["minLength"] != 43 || requestID["maxLength"] != 43 || exchangeProperties["code"] == nil || strings.Join(exchangeRequired, ",") != "request_id" {
		t.Fatalf("LDAP exchange schema = %#v", exchange)
	}
}

func TestDiscoveryOperationsIncludesAuthAndTokensButExcludesAdmin(t *testing.T) {
	router := chi.NewRouter()
	router.Route("/api/v1", func(api chi.Router) {
		api.Post("/server/auth/login", func(http.ResponseWriter, *http.Request) {})
		api.Post("/users/tokens", func(http.ResponseWriter, *http.Request) {})
		api.Get("/server/administration/settings", func(http.ResponseWriter, *http.Request) {})
		api.Get("/server/mcp", func(http.ResponseWriter, *http.Request) {})
	})
	operations := DiscoveryOperations(router, "/api/v1", "administration")
	if len(operations) != 2 {
		t.Fatalf("got %d discovery operations, want login and token creation: %+v", len(operations), operations)
	}
	for _, operation := range operations {
		if operation.Path == "/server/administration/settings" || operation.Path == "/server/mcp" {
			t.Errorf("internal operation leaked into discovery: %+v", operation)
		}
	}
}

func TestRegistryMetadataFeedsOpenAPIAndDiscovery(t *testing.T) {
	registry := routecontract.NewRegistry(routecontract.Options{APIVersion: "v1", AdminPath: "admin"}, nil)
	router := routecontract.WrapRouter(chi.NewRouter(), registry)
	router.Route("/api/v1", func(api chi.Router) {
		api.Get("/urls", func(http.ResponseWriter, *http.Request) {})
		api.Get("/server/admin/settings", func(http.ResponseWriter, *http.Request) {})
	})

	openAPI := OpenAPIOperations(router, "/api/v1", "admin")
	if len(openAPI) != 2 {
		t.Fatalf("OpenAPIOperations = %#v, want listed GET and HEAD routes", openAPI)
	}
	discovery := DiscoveryOperations(router, "/api/v1", "admin")
	if len(discovery) != 1 || discovery[0].Path != "/urls" {
		t.Fatalf("DiscoveryOperations = %#v, want only the listed public route", discovery)
	}
	if discovery[0].Method != http.MethodGet {
		t.Fatalf("DiscoveryOperations method = %q, want GET without duplicate HEAD tools", discovery[0].Method)
	}
	openAPIMethods := make(map[string]bool, len(openAPI))
	for _, operation := range openAPI {
		openAPIMethods[operation.Method] = true
	}
	if !openAPIMethods[http.MethodGet] || !openAPIMethods[http.MethodHead] {
		t.Fatalf("OpenAPI methods = %#v, want GET and HEAD", openAPIMethods)
	}
	for _, operation := range openAPI {
		if operation.ID == "" || operation.Summary == "" || operation.Auth == "" {
			t.Errorf("registry metadata missing from operation: %#v", operation)
		}
	}
}

func TestOIDCBackchannelLogoutIsListedInOpenAPIOnlyWhenEnabled(t *testing.T) {
	registry := routecontract.NewRegistry(routecontract.Options{APIVersion: "v1", AdminPath: "administration"}, nil)
	router := routecontract.WrapRouter(chi.NewRouter(), registry)
	router.Post("/server/auth/oidc/{provider}/backchannel-logout", func(http.ResponseWriter, *http.Request) {})

	configWithLogout := config.DefaultConfig()
	configWithLogout.Server.Auth.OIDC.Enabled = true
	configWithLogout.Server.Auth.OIDC.Providers = []config.OIDCProvider{{Name: "corp", BackchannelLogout: true}}
	response := httptest.NewRecorder()
	SpecHandlerWithRoutes("dev", "/api/v1", "administration", router, configWithLogout)(response, httptest.NewRequest(http.MethodGet, "/api/swagger", nil))
	var enabledSpec struct {
		Paths map[string]map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &enabledSpec); err != nil {
		t.Fatal(err)
	}
	path := "/server/auth/oidc/{provider}/backchannel-logout"
	operation, ok := enabledSpec.Paths[path]["post"]
	if !ok {
		t.Fatal("enabled OIDC back-channel route is missing from OpenAPI")
	}
	if operation["x-mounted-when"] != "OIDC provider {provider} has backchannel_logout: true" {
		t.Fatalf("x-mounted-when = %v", operation["x-mounted-when"])
	}

	disabled := config.DefaultConfig()
	response = httptest.NewRecorder()
	SpecHandlerWithRoutes("dev", "/api/v1", "administration", router, disabled)(response, httptest.NewRequest(http.MethodGet, "/api/swagger", nil))
	var disabledSpec struct {
		Paths map[string]map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &disabledSpec); err != nil {
		t.Fatal(err)
	}
	if _, exists := disabledSpec.Paths[path]; exists {
		t.Fatal("disabled OIDC back-channel route remained in OpenAPI")
	}
	if operations := Operations(router, "/api/v1"); len(operations) != 0 {
		t.Fatalf("back-channel logout route leaked into MCP operations: %#v", operations)
	}
}

func TestOpenAPIDocumentsMCPAliasesWithRootServers(t *testing.T) {
	router := chi.NewRouter()
	router.Route("/api/v1", func(api chi.Router) {
		api.Post("/server/mcp", func(http.ResponseWriter, *http.Request) {})
	})
	router.Post("/api/mcp", func(http.ResponseWriter, *http.Request) {})
	router.Post("/mcp", func(http.ResponseWriter, *http.Request) {})
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/swagger", nil)
	SpecHandlerWithRoutes("dev", "/api/v1", "administration", router)(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusOK)
	}
	var spec struct {
		Paths map[string]map[string]map[string]interface{} `json:"paths"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &spec); err != nil {
		t.Fatalf("decode OpenAPI document: %v", err)
	}
	operationIDs := make(map[string]bool)
	var canonicalDescription interface{}
	for _, path := range []string{"/server/mcp", "/api/mcp", "/mcp"} {
		post, exists := spec.Paths[path]["post"]
		if !exists {
			t.Errorf("OpenAPI path %s has no POST operation", path)
			continue
		}
		if post["summary"] == "" || post["description"] == "" || post["x-caslink-auth"] != "Bearer required" {
			t.Errorf("OpenAPI MCP operation %s lacks its description or auth metadata: %#v", path, post)
		}
		if description, ok := post["description"].(string); !ok || !strings.Contains(description, "MCP Streamable HTTP endpoint") {
			t.Errorf("OpenAPI MCP operation %s lacks its localized endpoint description: %#v", path, post["description"])
		}
		if path == "/server/mcp" {
			canonicalDescription = post["description"]
		} else if post["description"] != canonicalDescription {
			t.Errorf("OpenAPI MCP alias %s has different endpoint documentation", path)
		}
		if post["x-description"] != post["description"] {
			t.Errorf("OpenAPI MCP operation %s has mismatched description extension", path)
		}
		if post["operationId"] == "" || post["requestBody"] == nil {
			t.Errorf("OpenAPI MCP operation %s lacks an operation ID or request body", path)
		}
		operationID, _ := post["operationId"].(string)
		if operationIDs[operationID] {
			t.Errorf("OpenAPI MCP route has duplicate operation ID %q", operationID)
		}
		operationIDs[operationID] = true
		if path != "/server/mcp" {
			servers, ok := post["servers"].([]interface{})
			var serverURL interface{}
			if ok && len(servers) == 1 {
				if server, serverOK := servers[0].(map[string]interface{}); serverOK {
					serverURL = server["url"]
				}
			}
			if serverURL != "/" {
				t.Errorf("OpenAPI MCP alias %s does not use the root server: %#v", path, post["servers"])
			}
		}
	}
}

func TestLocalizeOpenAPISpecTranslatesOperationFields(t *testing.T) {
	spec := map[string]interface{}{
		"info": map[string]interface{}{},
		"paths": map[string]interface{}{
			"/urls": map[string]interface{}{
				"get": map[string]interface{}{
					"summary":     "Read /urls",
					"description": "Read resource",
					"parameters":  []map[string]interface{}{{"name": "page", "schema": map[string]interface{}{"type": "integer"}}},
					"x-caslink-input-schema": map[string]interface{}{
						"type":       "object",
						"properties": map[string]interface{}{"code": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "Successful response",
							"content": map[string]interface{}{"application/json": map[string]interface{}{
								"schema": map[string]interface{}{"type": "object"},
							}},
						},
					},
				},
			},
		},
	}
	localizeOpenAPISpec(spec, "es")
	info := spec["info"].(map[string]interface{})
	if info["title"] != "API de Caslink" || info["description"] != "API de acortador de URL autohospedado." {
		t.Fatalf("localized OpenAPI info = %#v", info)
	}
	operation := spec["paths"].(map[string]interface{})["/urls"].(map[string]interface{})["get"].(map[string]interface{})
	if operation["summary"] != "Leer /urls" || operation["description"] != operation["x-description"] {
		t.Fatalf("localized OpenAPI operation = %#v", operation)
	}
	response := operation["responses"].(map[string]interface{})["200"].(map[string]interface{})
	if response["description"] != "Respuesta correcta" {
		t.Fatalf("localized response = %#v", response)
	}
	parameter := operation["parameters"].([]map[string]interface{})[0]
	if parameter["description"] != "Parámetro de la solicitud: page." {
		t.Fatalf("localized parameter = %#v", parameter)
	}
	inputSchema := operation["x-caslink-input-schema"].(map[string]interface{})
	if inputSchema["description"] != "Esquema de request." || inputSchema["properties"].(map[string]interface{})["code"].(map[string]interface{})["description"] != "Esquema de code." {
		t.Fatalf("localized input schema = %#v", inputSchema)
	}
	responseSchema := response["content"].(map[string]interface{})["application/json"].(map[string]interface{})["schema"].(map[string]interface{})
	if responseSchema["description"] != "Esquema de response." {
		t.Fatalf("localized response schema = %#v", responseSchema)
	}
}

func TestOpenAPIOperationsUseRegisteredMCPMetadata(t *testing.T) {
	registry := routecontract.NewRegistry(routecontract.Options{APIVersion: "v1", AdminPath: "administration"}, nil)
	router := routecontract.WrapRouter(chi.NewRouter(), registry)
	router.Route("/api/v1", func(api chi.Router) {
		api.Post("/server/mcp", func(http.ResponseWriter, *http.Request) {})
	})
	router.Post("/api/mcp", func(http.ResponseWriter, *http.Request) {})
	router.Post("/mcp", func(http.ResponseWriter, *http.Request) {})

	operations := OpenAPIOperations(router, "/api/v1", "administration")
	byPath := make(map[string]Operation, len(operations))
	for _, operation := range operations {
		byPath[operation.Path] = operation
	}
	var canonicalDescription string
	for _, path := range []string{"/server/mcp", "/api/mcp", "/mcp"} {
		operation, ok := byPath[path]
		if !ok {
			t.Errorf("registered MCP route %s is missing from OpenAPI operations", path)
			continue
		}
		if operation.Auth != "Bearer required" {
			t.Errorf("MCP route %s auth = %q, want bearer requirement", path, operation.Auth)
		}
		if path == "/server/mcp" {
			canonicalDescription = operation.Description
		} else if operation.Description != canonicalDescription {
			t.Errorf("MCP alias %s description differs from canonical route", path)
		}
	}
}

func TestOpenAPIDocumentsRegisteredAdminAndAuthRoutes(t *testing.T) {
	router := chi.NewRouter()
	router.Route("/api/v1", func(api chi.Router) {
		api.Get("/server/administration/settings", func(http.ResponseWriter, *http.Request) {})
		api.Post("/server/auth/logout", func(http.ResponseWriter, *http.Request) {})
		api.Get("/server/metrics", func(http.ResponseWriter, *http.Request) {})
	})
	router.Get("/api/graphql", func(http.ResponseWriter, *http.Request) {})
	recorder := httptest.NewRecorder()
	SpecHandlerWithRoutes("dev", "/api/v1", "administration", router)(recorder, httptest.NewRequest(http.MethodGet, "/api/swagger", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("OpenAPI status = %d", recorder.Code)
	}
	var spec struct {
		Paths map[string]map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &spec); err != nil {
		t.Fatal(err)
	}
	for _, route := range []struct{ path, method string }{
		{"/server/auth/logout", "post"},
		{"/api/graphql", "get"},
	} {
		if spec.Paths[route.path][route.method] == nil {
			t.Errorf("OpenAPI is missing %s %s", route.method, route.path)
		}
	}
	if _, exists := spec.Paths["/server/administration/settings"]; exists {
		t.Fatal("public OpenAPI exposed an operator-only route")
	}
	if _, exists := spec.Paths["/api/v1/api/graphql"]; exists {
		t.Fatal("unversioned root alias was incorrectly nested below the API prefix")
	}
	if _, exists := spec.Paths["/server/metrics"]; exists {
		t.Fatal("internal metrics endpoint was exposed in OpenAPI")
	}
}

func TestOperationIDsAreAssignedBeforeVisibilityFilters(t *testing.T) {
	router := chi.NewRouter()
	router.Route("/api/v1", func(api chi.Router) {
		api.Get("/server/administration/settings", func(http.ResponseWriter, *http.Request) {})
		api.Get("/server/admin/settings", func(http.ResponseWriter, *http.Request) {})
	})
	mcp := Operations(router, "/api/v1", "administration")
	discovery := DiscoveryOperations(router, "/api/v1", "administration")
	var publicMCPID, publicDiscoveryID string
	for _, operation := range mcp {
		if operation.Path == "/server/admin/settings" {
			publicMCPID = operation.ID
		}
	}
	for _, operation := range discovery {
		if operation.Path == "/server/admin/settings" {
			publicDiscoveryID = operation.ID
		}
	}
	if publicMCPID == "" || publicDiscoveryID == "" || publicMCPID != publicDiscoveryID {
		t.Fatalf("visible operation IDs differ: MCP=%q discovery=%q", publicMCPID, publicDiscoveryID)
	}
}

// TestGetTheme covers the priority order documented in swagger/theme.go:
// request > config > default(dark), with invalid values at either level
// falling through to the next source rather than being accepted verbatim.
func TestGetTheme(t *testing.T) {
	tests := []struct {
		name      string
		requested string
		config    string
		want      string
	}{
		{"empty request and config defaults to dark", "", "", ThemeDark},
		{"valid request wins over valid config", ThemeLight, ThemeDark, ThemeLight},
		{"valid request wins over empty config", ThemeAuto, "", ThemeAuto},
		{"invalid request falls through to valid config", "neon", ThemeLight, ThemeLight},
		{"invalid request and empty config defaults to dark", "neon", "", ThemeDark},
		{"empty request falls through to valid config", "", ThemeAuto, ThemeAuto},
		{"empty request falls through to invalid config, defaults to dark", "", "neon", ThemeDark},
		{"invalid request and invalid config defaults to dark", "neon", "also-neon", ThemeDark},
		{"request dark explicit", ThemeDark, ThemeLight, ThemeDark},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := GetTheme(tt.requested, tt.config); got != tt.want {
				t.Errorf("GetTheme(%q, %q) = %q, want %q", tt.requested, tt.config, got, tt.want)
			}
		})
	}
}

// TestGenerateOpenAPISpec_VersionSubstitution verifies the version parameter
// flows through into info.version rather than being hardcoded or dropped.
func TestGenerateOpenAPISpec_VersionSubstitution(t *testing.T) {
	spec := generateOpenAPISpec("1.2.3", "/api/v1")

	info, ok := spec["info"].(map[string]interface{})
	if !ok {
		t.Fatalf("spec[\"info\"] is not a map: %T", spec["info"])
	}
	if got := info["version"]; got != "1.2.3" {
		t.Errorf("info.version = %v, want %q", got, "1.2.3")
	}
	if info["title"] != "Caslink API" {
		t.Errorf("info.title = %v, want %q", info["title"], "Caslink API")
	}
}

// TestGenerateOpenAPISpec_DoesNotInventRoutes ensures route descriptions come
// from the registered route metadata instead of a stale hardcoded list.
func TestGenerateOpenAPISpec_DoesNotInventRoutes(t *testing.T) {
	spec := generateOpenAPISpec("dev", "/api/v1")
	paths, ok := spec["paths"].(map[string]interface{})
	if !ok {
		t.Fatalf("spec[\"paths\"] is not a map: %T", spec["paths"])
	}
	if len(paths) != 0 {
		t.Fatalf("base OpenAPI document invented route paths: %#v", paths)
	}
}

func TestSpecHandlerUsesRegisteredRoutes(t *testing.T) {
	router := chi.NewRouter()
	router.Route("/api/v1", func(api chi.Router) {
		api.Get("/urls/{code}", func(http.ResponseWriter, *http.Request) {})
	})
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/swagger", nil)
	SpecHandlerWithRoutes("dev", "/api/v1", "administration", router)(recorder, request)
	var spec map[string]interface{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &spec); err != nil {
		t.Fatalf("decode OpenAPI document: %v", err)
	}
	paths, ok := spec["paths"].(map[string]interface{})
	if !ok {
		t.Fatalf("spec paths type = %T", spec["paths"])
	}
	if _, ok := paths["/urls/{code}"]; !ok {
		t.Fatalf("registered route missing from OpenAPI paths: %#v", paths)
	}
	if _, ok := paths["/urls"]; ok {
		t.Fatalf("unregistered route leaked into OpenAPI paths: %#v", paths)
	}
}

func TestSpecHandlerBuildsRequestScopedServerURL(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://example.test/mount/server/swagger", nil)
	serverConfig := &config.ServerConfig{}
	serverConfig.Server.Mode = "development"
	serverConfig.Server.Domains = []string{"example.test"}
	serverConfig.Server.BaseURL = "/mount"
	recorder := httptest.NewRecorder()
	SpecHandlerWithRoutes("dev", "/api/v1", "administration", chi.NewRouter(), serverConfig)(recorder, request)

	var spec struct {
		Servers []map[string]string `json:"servers"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &spec); err != nil {
		t.Fatalf("decode OpenAPI document: %v", err)
	}
	if len(spec.Servers) != 1 || spec.Servers[0]["url"] != "http://example.test/mount/" {
		t.Fatalf("servers = %#v, want request-scoped public origin with base path", spec.Servers)
	}
}

// TestSpecHandler_ServesValidJSON verifies the HTTP handler wraps
// generateOpenAPISpec correctly: 200 status, application/json content type,
// and a body that decodes back into the same version/paths shape.
func TestSpecHandler_ServesValidJSON(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/swagger", nil)
	rec := httptest.NewRecorder()

	SpecHandler("9.9.9", "/api/v1")(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/json")
	}

	var decoded map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("response body is not valid JSON: %v", err)
	}
	info, ok := decoded["info"].(map[string]interface{})
	if !ok {
		t.Fatalf("decoded[\"info\"] is not a map: %T", decoded["info"])
	}
	if info["version"] != "9.9.9" {
		t.Errorf("decoded info.version = %v, want %q", info["version"], "9.9.9")
	}
}

// TestHandler_ThemeSelection verifies the Swagger UI page renders the
// correct embedded CSS block depending on the ?theme= query param, and that
// the documented default (dark, when the param is omitted) actually applies.
func TestHandler_ThemeSelection(t *testing.T) {
	tests := []struct {
		name       string
		query      string
		wantSubstr string
	}{
		{"no theme param defaults to dark", "", "#282a36"},
		{"explicit dark theme", "?theme=dark", "#282a36"},
		{"explicit light theme", "?theme=light", "#f5f5f5"},
		// Handler does not validate theme values the way GetTheme does — any
		// non-"dark" string falls through to the light-theme branch in the
		// template's {{if eq .Theme "dark"}} check. This test documents that
		// actual (permissive) behavior rather than assuming validation exists.
		{"unrecognized theme falls back to light branch", "?theme=neon", "#f5f5f5"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/server/docs/swagger"+tt.query, nil)
			rec := httptest.NewRecorder()

			Handler("1.0.0", "/api/v1")(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
			}
			if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
				t.Errorf("Content-Type = %q, want text/html prefix", ct)
			}
			body := rec.Body.String()
			if !strings.Contains(body, tt.wantSubstr) {
				t.Errorf("body missing expected theme marker %q", tt.wantSubstr)
			}
			if !strings.Contains(body, "API Documentation — Caslink") {
				t.Error("body missing page title")
			}
		})
	}
}

func TestHandlerLocalizesPageShellAndSpecLanguage(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/server/docs/swagger?lang=es", nil)
	recorder := httptest.NewRecorder()
	handler := i18n.LanguageMiddleware(Handler("1.0.0", "/api/v1"))
	handler.ServeHTTP(recorder, request)
	body := recorder.Body.String()
	for _, expected := range []string{`<html lang="es" dir="ltr">`, "Documentación de API - Caslink", `\/api\/v1\/server\/swagger?lang=es`} {
		if !strings.Contains(body, expected) {
			t.Errorf("localized Swagger page missing %q", expected)
		}
	}
}

// TestStaticHandler_ServesEmbeddedAssets verifies the vendored Swagger UI
// assets are reachable at the documented prefix and that the handler 404s
// for paths that don't exist in the embedded FS (rather than panicking or
// serving a directory listing).
func TestStaticHandler_ServesEmbeddedAssets(t *testing.T) {
	handler := StaticHandler()

	tests := []struct {
		name       string
		path       string
		wantStatus int
	}{
		{"bundle js served", "/server/docs/swagger/static/swagger-ui-bundle.js", http.StatusOK},
		{"css served", "/server/docs/swagger/static/swagger-ui.css", http.StatusOK},
		{"unknown asset 404s", "/server/docs/swagger/static/does-not-exist.js", http.StatusNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tt.path, nil)
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if tt.wantStatus == http.StatusOK && rec.Body.Len() == 0 {
				t.Error("expected non-empty body for served asset")
			}
		})
	}
}
