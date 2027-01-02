package swagger

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/server/routecontract"
)

// Operation is the shared machine-readable description used by OpenAPI and
// MCP. IDs are derived deterministically from the HTTP method and route shape.
type Operation struct {
	ID             string
	Method         string
	Path           string
	Servers        []map[string]interface{}
	Auth           string
	Summary        string
	Description    string
	AdminOnly      bool
	InputSchema    map[string]interface{}
	Listed         bool
	Internal       bool
	MountedWhen    string
	Request        any
	Response       any
	ResponseStatus int
	Primary        string
	Message        string
	Binary         string
}

type domainTargetSchema struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

type domainSchema struct {
	ID                 int64               `json:"id"`
	Domain             string              `json:"domain"`
	Target             *domainTargetSchema `json:"target"`
	WebEnabled         bool                `json:"web_enabled"`
	CoverSubdomains    bool                `json:"cover_subdomains"`
	Status             string              `json:"status"`
	VerificationStatus string              `json:"verification_status"`
	VerificationToken  string              `json:"verification_token"`
	SSLStatus          string              `json:"ssl_status"`
	SSLChallenge       string              `json:"ssl_challenge,omitempty"`
	SSLExpiresAt       string              `json:"ssl_expires_at,omitempty"`
}

type domainDNSRecordSchema struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

type domainDNSRoutingSchema struct {
	Target       string   `json:"target,omitempty"`
	TargetIPs    []string `json:"target_ips,omitempty"`
	Instructions string   `json:"instructions"`
}

type domainDNSInstructionsSchema struct {
	Verification domainDNSRecordSchema  `json:"verification"`
	Routing      domainDNSRoutingSchema `json:"routing"`
}

type domainSSLStatusSchema struct {
	Enabled       bool   `json:"enabled"`
	Status        string `json:"status"`
	ExpiresAt     string `json:"expires_at,omitempty"`
	ChallengeType string `json:"challenge_type"`
	AutoManaged   bool   `json:"auto_managed"`
	Eligible      bool   `json:"eligible"`
}

type domainListDataSchema struct {
	Domains []domainSchema `json:"domains"`
}

type domainItemDataSchema struct {
	Domain domainSchema `json:"domain"`
}

type domainCreateDataSchema struct {
	ID                 int64                       `json:"id"`
	Domain             string                      `json:"domain"`
	Target             *domainTargetSchema         `json:"target"`
	WebEnabled         bool                        `json:"web_enabled"`
	CoverSubdomains    bool                        `json:"cover_subdomains"`
	Status             string                      `json:"status"`
	VerificationStatus string                      `json:"verification_status"`
	VerificationToken  string                      `json:"verification_token"`
	DNSInstructions    domainDNSInstructionsSchema `json:"dns_instructions"`
}

type domainDNSDataSchema struct {
	DNSInstructions domainDNSInstructionsSchema `json:"dns_instructions"`
}

type domainSSLDataSchema struct {
	Domain       string `json:"domain"`
	SSLStatus    string `json:"ssl_status"`
	SSLChallenge string `json:"ssl_challenge"`
	SSLIssuedAt  string `json:"ssl_issued_at,omitempty"`
	SSLExpiresAt string `json:"ssl_expires_at,omitempty"`
}

type domainListEnvelopeSchema struct {
	OK   bool                 `json:"ok"`
	Data domainListDataSchema `json:"data"`
}

type domainItemEnvelopeSchema struct {
	OK   bool                 `json:"ok"`
	Data domainItemDataSchema `json:"data"`
}

type domainCreateEnvelopeSchema struct {
	OK   bool                   `json:"ok"`
	Data domainCreateDataSchema `json:"data"`
}

type domainDNSEnvelopeSchema struct {
	OK   bool                `json:"ok"`
	Data domainDNSDataSchema `json:"data"`
}

type domainSSLEnvelopeSchema struct {
	OK   bool                `json:"ok"`
	Data domainSSLDataSchema `json:"data"`
}

type domainSSLStatusDataSchema struct {
	SSL domainSSLStatusSchema `json:"ssl"`
}

type domainSSLStatusEnvelopeSchema struct {
	OK   bool                      `json:"ok"`
	Data domainSSLStatusDataSchema `json:"data"`
}

// Operations returns API routes eligible for MCP tool discovery.
func Operations(routes chi.Routes, apiBasePath string, adminPaths ...string) []Operation {
	return filteredOperations(routes, apiBasePath, false, false, adminPaths...)
}

// DiscoveryOperations returns public and authenticated non-admin API
// operations suitable for llms.txt and public discovery.
func DiscoveryOperations(routes chi.Routes, apiBasePath string, adminPaths ...string) []Operation {
	return filteredOperations(routes, apiBasePath, true, false, adminPaths...)
}

// OpenAPIOperations returns the mounted routes marked Listed for the public
// OpenAPI document. Operator-only and service routes remain undisclosed.
func OpenAPIOperations(routes chi.Routes, apiBasePath string, adminPaths ...string) []Operation {
	return filteredOperations(routes, apiBasePath, false, true, adminPaths...)
}

// MountedOpenAPIOperations returns only operations enabled for this server
// instance. Build-time generation uses OpenAPIOperations for the full superset.
func MountedOpenAPIOperations(routes chi.Routes, apiBasePath string, adminPaths ...string) []Operation {
	adminPath := "administration"
	if len(adminPaths) > 0 && strings.TrimSpace(adminPaths[0]) != "" {
		adminPath = strings.Trim(adminPaths[0], "/")
	}
	if registry, ok := routes.(interface{ MountedRoutes() []routecontract.Route }); ok {
		operations := registryOperations(registry.MountedRoutes(), apiBasePath, adminPath, false, true)
		operations = uniqueOperations(operations)
		assignUniqueOperationIDs(operations)
		return operations
	}
	return OpenAPIOperations(routes, apiBasePath, adminPath)
}

func filteredOperations(routes chi.Routes, apiBasePath string, discovery, includeAll bool, adminPaths ...string) []Operation {
	var operations []Operation
	adminPath := "administration"
	if len(adminPaths) > 0 && strings.TrimSpace(adminPaths[0]) != "" {
		adminPath = strings.Trim(adminPaths[0], "/")
	}
	if registry, ok := routes.(interface{ AllRoutes() []routecontract.Route }); ok {
		definitions := registry.AllRoutes()
		if discovery || !includeAll {
			if mounted, ok := routes.(interface{ MountedRoutes() []routecontract.Route }); ok {
				definitions = mounted.MountedRoutes()
			}
		}
		operations = registryOperations(definitions, apiBasePath, adminPath, discovery, includeAll)
	} else {
		collectOperations(routes, apiBasePath, adminPath, "", &operations)
	}
	operations = uniqueOperations(operations)
	sort.Slice(operations, func(i, j int) bool {
		if operations[i].Path == operations[j].Path {
			return operations[i].Method < operations[j].Method
		}
		return operations[i].Path < operations[j].Path
	})
	assignUniqueOperationIDs(operations)
	filtered := operations[:0]
	for _, op := range operations {
		if !includeAll && op.Method == http.MethodHead {
			continue
		}
		if (discovery || includeAll) && !op.Listed {
			continue
		}
		if discovery {
			if op.AdminOnly || excludedDiscoveryPath(op.Path) {
				continue
			}
		} else if !includeAll && excludedMCPPath(op.Path) {
			continue
		}
		filtered = append(filtered, op)
	}
	operations = filtered
	openAPISpec := generateOpenAPISpec("", apiBasePath)
	openAPIPaths, _ := openAPISpec["paths"].(map[string]interface{})
	for i := range operations {
		if pathItem, ok := openAPIPaths[operations[i].Path].(map[string]interface{}); ok {
			if definition, ok := pathItem[strings.ToLower(operations[i].Method)].(map[string]interface{}); ok {
				if summary, ok := definition["summary"].(string); ok && summary != "" {
					operations[i].Summary = summary
				}
				if description, ok := definition["description"].(string); ok && description != "" {
					operations[i].Description = description
				}
				operations[i].InputSchema = mergeInputSchema(operations[i].InputSchema, definition)
			}
		}
	}
	sort.Slice(operations, func(i, j int) bool {
		if operations[i].Path == operations[j].Path {
			return operations[i].Method < operations[j].Method
		}
		return operations[i].Path < operations[j].Path
	})
	return operations
}

func registryOperations(routes []routecontract.Route, apiBasePath, adminPath string, discovery, includeAll bool) []Operation {
	operations := make([]Operation, 0, len(routes))
	for _, route := range routes {
		if route.Class != routecontract.API || route.Internal {
			continue
		}
		path := route.Path
		servers := []map[string]interface{}(nil)
		switch {
		case strings.HasPrefix(path, "/server/auth/oidc/") && strings.HasSuffix(path, "/backchannel-logout"):
			servers = []map[string]interface{}{{"url": "/", "description": "Server authentication endpoint"}}
		case path == apiBasePath:
			servers = []map[string]interface{}{{"url": "/", "description": "Versioned API root"}}
		case strings.HasPrefix(path, strings.TrimSuffix(apiBasePath, "/")+"/"):
			path = strings.TrimPrefix(path, strings.TrimSuffix(apiBasePath, "/"))
		case strings.HasPrefix(path, "/api/") || path == "/mcp":
			servers = []map[string]interface{}{{"url": "/", "description": "Unversioned API alias"}}
		default:
			continue
		}
		if strings.Contains(path, "*") {
			continue
		}
		adminOnly := route.Auth == "operator" || strings.HasPrefix(path, "/server/"+adminPath+"/")
		if includeAll && !route.Listed {
			continue
		}
		if discovery && (!route.Listed || adminOnly || route.Auth == "service") {
			continue
		}
		if !includeAll && excludedMCPPath(path) {
			continue
		}
		summary := route.Summary
		if summary == "" || summary == route.Method+" "+route.Path {
			summary = operationSummary(route.Method, path)
		}
		description := route.Purpose
		if description == "" {
			description = describeOperation(route.Method, path)
		}
		inputSchema := operationInputSchema(route.Method, path)
		if route.Request != nil && !isCustomDomainAPIPath(path) {
			inputSchema = schemaForModel(route.Request)
		}
		operations = append(operations, Operation{
			ID:             route.OperationID,
			Method:         route.Method,
			Path:           path,
			Servers:        servers,
			Auth:           route.Auth,
			Summary:        summary,
			Description:    description,
			AdminOnly:      adminOnly,
			InputSchema:    inputSchema,
			Listed:         route.Listed,
			Internal:       route.Internal,
			MountedWhen:    mountedWhenForRoute(route),
			Request:        route.Request,
			Response:       route.Response,
			ResponseStatus: route.ResponseStatus,
			Primary:        route.Primary,
			Message:        route.Message,
			Binary:         route.Binary,
		})
		if response := domainOperationResponse(route.Method, path); response != nil {
			operations[len(operations)-1].Response = response
			operations[len(operations)-1].Description = appendDomainTokenDescription(operations[len(operations)-1].Description)
		}
	}
	return operations
}

func mountedWhenForRoute(route routecontract.Route) string {
	if strings.HasPrefix(route.Path, "/server/auth/oidc/") && strings.HasSuffix(route.Path, "/backchannel-logout") {
		return "OIDC provider {provider} has backchannel_logout: true"
	}
	if route.MountedWhen == "" {
		return routecontract.ConditionForPath(route.Path)
	}
	return route.MountedWhen
}

func schemaForModel(model any) map[string]interface{} {
	if model == nil {
		return map[string]interface{}{"type": "object", "additionalProperties": true}
	}
	typeValue, ok := model.(reflect.Type)
	if !ok {
		typeValue = reflect.TypeOf(model)
	}
	return schemaForType(typeValue, make(map[reflect.Type]bool))
}

func schemaForType(typeValue reflect.Type, stack map[reflect.Type]bool) map[string]interface{} {
	if typeValue == nil {
		return map[string]interface{}{}
	}
	if typeValue.Kind() == reflect.Pointer {
		return schemaForType(typeValue.Elem(), stack)
	}
	switch typeValue.Kind() {
	case reflect.Struct:
		if stack[typeValue] {
			return map[string]interface{}{"type": "object", "additionalProperties": true}
		}
		stack[typeValue] = true
		defer delete(stack, typeValue)
		properties := make(map[string]interface{})
		var required []string
		for index := 0; index < typeValue.NumField(); index++ {
			field := typeValue.Field(index)
			if !field.IsExported() {
				continue
			}
			jsonName, options, _ := strings.Cut(field.Tag.Get("json"), ",")
			if jsonName == "-" {
				continue
			}
			if jsonName == "" {
				jsonName = field.Name
			}
			properties[jsonName] = schemaForType(field.Type, stack)
			if !strings.Contains(","+options+",", ",omitempty,") && field.Type.Kind() != reflect.Pointer {
				required = append(required, jsonName)
			}
		}
		schema := map[string]interface{}{"type": "object", "properties": properties}
		if len(required) > 0 {
			schema["required"] = required
		}
		return schema
	case reflect.Slice, reflect.Array:
		return map[string]interface{}{"type": "array", "items": schemaForType(typeValue.Elem(), stack)}
	case reflect.Map:
		return map[string]interface{}{"type": "object", "additionalProperties": schemaForType(typeValue.Elem(), stack)}
	case reflect.Bool:
		return map[string]interface{}{"type": "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return map[string]interface{}{"type": "integer"}
	case reflect.Float32, reflect.Float64:
		return map[string]interface{}{"type": "number"}
	case reflect.String:
		return map[string]interface{}{"type": "string"}
	default:
		return map[string]interface{}{}
	}
}

func uniqueOperations(operations []Operation) []Operation {
	seen := make(map[string]struct{}, len(operations))
	unique := make([]Operation, 0, len(operations))
	for _, operation := range operations {
		key := operation.Method + " " + operation.Path
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		unique = append(unique, operation)
	}
	return unique
}

func assignUniqueOperationIDs(operations []Operation) {
	used := make(map[string]bool, len(operations))
	for i := range operations {
		base := operations[i].ID
		if !used[base] {
			used[base] = true
			continue
		}
		digest := sha256.Sum256([]byte(operations[i].Method + " " + operations[i].Path))
		suffix := hex.EncodeToString(digest[:4])
		stem := base + "By" + strings.ToUpper(suffix[:1]) + suffix[1:]
		candidate := stem
		for suffix := 2; used[candidate]; suffix++ {
			candidate = stem + "Duplicate" + strconv.Itoa(suffix)
		}
		operations[i].ID = candidate
		used[candidate] = true
	}
}

func collectOperations(routes chi.Routes, apiBasePath, adminPath, prefix string, out *[]Operation) {
	if routes == nil {
		return
	}
	for _, route := range routes.Routes() {
		fullPattern := route.Pattern
		if prefix != "" && !strings.HasPrefix(fullPattern, prefix) {
			// Direct aliases are registered at the root router. Chi's route
			// tree can expose them while descending a scoped router; they are
			// documented separately and must not be rewritten beneath the API
			// prefix.
			if strings.HasPrefix(fullPattern, "/api/") || fullPattern == "/healthz" || fullPattern == "/metrics" {
				continue
			}
			fullPattern = strings.TrimSuffix(prefix, "/") + "/" + strings.TrimPrefix(fullPattern, "/")
		}
		if route.SubRoutes != nil {
			nextPrefix := strings.TrimSuffix(fullPattern, "/*")
			collectOperations(route.SubRoutes, apiBasePath, adminPath, nextPrefix, out)
		}
		path := fullPattern
		var servers []map[string]interface{}
		switch {
		case path == apiBasePath:
			servers = []map[string]interface{}{{"url": "/", "description": "Versioned API root"}}
		case strings.HasPrefix(path, strings.TrimSuffix(apiBasePath, "/")+"/"):
			path = strings.TrimPrefix(path, strings.TrimSuffix(apiBasePath, "/"))
		case strings.HasPrefix(path, "/api/") || path == "/mcp":
			servers = []map[string]interface{}{{"url": "/", "description": "Unversioned API alias"}}
		default:
			continue
		}
		if strings.Contains(path, "*") {
			continue
		}
		if strings.HasPrefix(path, "/internal/") || path == "/internal" || isInternalPath(path) {
			continue
		}
		methods := make([]string, 0, len(route.Handlers))
		for method := range route.Handlers {
			if method != "*" && method != "OPTIONS" && method != "HEAD" {
				methods = append(methods, method)
			}
		}
		sort.Strings(methods)
		for _, method := range methods {
			id := operationID(method, path, adminPath)
			adminOnly := strings.HasPrefix(path, "/server/"+adminPath+"/")
			auth := ""
			if path == "/server/mcp" || path == "/api/mcp" || path == "/mcp" {
				auth = "Bearer required"
			}
			*out = append(*out, Operation{
				ID: id, Method: method, Path: path, Servers: servers, Auth: auth,
				Summary:     operationSummary(method, path),
				Description: describeOperation(method, path),
				AdminOnly:   adminOnly,
				Listed:      !adminOnly,
				InputSchema: operationInputSchema(method, path),
			})
			if response := domainOperationResponse(method, path); response != nil {
				last := len(*out) - 1
				(*out)[last].Response = response
				(*out)[last].Description = appendDomainTokenDescription((*out)[last].Description)
			}
		}
	}
}

func isInternalPath(path string) bool {
	for _, prefix := range []string{"/server/metrics", "/server/debug", "/server/tor/control", "/api/metrics", "/api/debug", "/api/tor/control", "/metrics", "/debug", "/tor/control"} {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	if strings.HasPrefix(path, "/api/") {
		parts := strings.SplitN(strings.TrimPrefix(path, "/api/"), "/", 2)
		if len(parts) == 2 {
			for _, prefix := range []string{"debug", "server/debug", "tor/control", "server/tor/control"} {
				if parts[1] == prefix || strings.HasPrefix(parts[1], prefix+"/") {
					return true
				}
			}
		}
	}
	return false
}

func describeOperation(method, path string) string {
	if method == http.MethodPatch && path == "/server/admin/metrics" {
		return "Updates validated metrics and remote Loki settings. Credential fields are write-only and stored in secrets.yml; unknown fields and invalid values are rejected."
	}
	if path == "/server/mcp" || path == "/api/mcp" || path == "/mcp" {
		return "MCP Streamable HTTP endpoint. Requires the same Bearer token as the REST API; accepts JSON-RPC 2.0 requests and returns JSON or an accepted progress stream."
	}
	verb := map[string]string{
		http.MethodGet: "Reads or lists", http.MethodPost: "Creates or submits",
		http.MethodPut: "Replaces", http.MethodPatch: "Updates", http.MethodDelete: "Deletes",
	}[method]
	if verb == "" {
		verb = "Calls"
	}
	return verb + " the API resource at " + path + ". The existing API handler applies request validation, authentication, and ownership checks."
}

func mergeInputSchema(base map[string]interface{}, operation map[string]interface{}) map[string]interface{} {
	properties, _ := base["properties"].(map[string]interface{})
	properties = cloneMap(properties)
	required, _ := base["required"].([]string)
	required = append([]string(nil), required...)
	parameters, _ := operation["parameters"].([]map[string]interface{})
	for _, parameter := range parameters {
		name, _ := parameter["name"].(string)
		if name == "" {
			continue
		}
		schema, _ := parameter["schema"].(map[string]interface{})
		if schema == nil {
			schema = map[string]interface{}{"type": "string"}
		}
		properties[name] = schema
		if parameter["required"] == true {
			required = append(required, name)
		}
	}
	requestBody, _ := operation["requestBody"].(map[string]interface{})
	content, _ := requestBody["content"].(map[string]interface{})
	jsonContent, _ := content["application/json"].(map[string]interface{})
	bodySchema, _ := jsonContent["schema"].(map[string]interface{})
	if bodyProperties, ok := bodySchema["properties"].(map[string]interface{}); ok {
		for name, schema := range bodyProperties {
			properties[name] = schema
		}
	}
	if bodyRequired, ok := bodySchema["required"].([]string); ok {
		required = append(required, bodyRequired...)
	}
	return map[string]interface{}{"type": "object", "properties": properties, "required": uniqueStrings(required), "additionalProperties": true}
}

func cloneMap(source map[string]interface{}) map[string]interface{} {
	cloned := make(map[string]interface{}, len(source))
	for key, value := range source {
		cloned[key] = value
	}
	return cloned
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	unique := make([]string, 0, len(values))
	for _, value := range values {
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		unique = append(unique, value)
	}
	return unique
}

func excludedMCPPath(path string) bool {
	for _, prefix := range []string{
		"/server/preferences", "/server/help/mcp", "/users/tokens", "/orgs/{slug}/tokens",
	} {
		if path == prefix || strings.HasPrefix(path, strings.TrimSuffix(prefix, "/")+"/") {
			return true
		}
	}
	for _, segment := range strings.Split(strings.ToLower(path), "/") {
		switch segment {
		case "login", "logout", "register", "registration", "reset", "password", "2fa", "totp", "passkey", "token", "tokens", "oauth", "oidc", "saml", "setup":
			return true
		}
	}
	return false
}

func excludedDiscoveryPath(path string) bool {
	return path == "/server/mcp" || path == "/server/preferences" || strings.HasPrefix(path, "/server/preferences/") || strings.HasPrefix(path, "/internal/") || (strings.HasPrefix(path, "/server/auth/oidc/") && strings.HasSuffix(path, "/backchannel-logout"))
}

func operationID(method, path, adminPath string) string {
	path = strings.Replace(path, "/server/"+adminPath+"/", "/server/admin/", 1)
	var b strings.Builder
	write := func(s string) {
		for _, r := range strings.ToLower(s) {
			if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
				b.WriteRune(r)
			} else if b.Len() > 0 && !strings.HasSuffix(b.String(), "_") {
				b.WriteByte('_')
			}
		}
	}
	write(method)
	write(path)
	parts := strings.Split(strings.Trim(b.String(), "_"), "_")
	if len(parts) == 0 {
		return "operation"
	}
	for i := 1; i < len(parts); i++ {
		if parts[i] != "" {
			parts[i] = strings.ToUpper(parts[i][:1]) + parts[i][1:]
		}
	}
	return strings.Join(parts, "")
}

func operationSummary(method, path string) string {
	return strings.ToUpper(method) + " " + path
}

func isCustomDomainAPIPath(path string) bool {
	return strings.HasPrefix(path, "/users/domains") || strings.HasPrefix(path, "/orgs/{slug}/domains")
}

func isDomainCollectionPath(path string) bool {
	return path == "/users/domains" || path == "/orgs/{slug}/domains"
}

func booleanDomainRequestSchema(field string) map[string]interface{} {
	return map[string]interface{}{
		"type":       "object",
		"properties": map[string]interface{}{field: map[string]interface{}{"type": "boolean"}},
		"required":   []string{field}, "additionalProperties": false,
	}
}

func domainOperationResponse(method, path string) any {
	if !isCustomDomainAPIPath(path) {
		return nil
	}
	switch {
	case method == http.MethodGet && isDomainCollectionPath(path):
		return domainListEnvelopeSchema{}
	case method == http.MethodPost && isDomainCollectionPath(path):
		return domainCreateEnvelopeSchema{}
	case method == http.MethodGet && strings.HasSuffix(path, "/dns"):
		return domainDNSEnvelopeSchema{}
	case method == http.MethodGet && strings.HasSuffix(path, "/ssl"):
		return domainSSLStatusEnvelopeSchema{}
	case method == http.MethodPost && strings.HasSuffix(path, "/ssl"):
		return domainSSLEnvelopeSchema{}
	case method == http.MethodPost && strings.HasSuffix(path, "/ssl/renew"):
		return domainSSLEnvelopeSchema{}
	case method == http.MethodPost && (strings.HasSuffix(path, "/target") || strings.HasSuffix(path, "/subdomains") || strings.HasSuffix(path, "/web")):
		return domainItemEnvelopeSchema{}
	case method == http.MethodGet && strings.Count(strings.TrimPrefix(path, "/users/domains/"), "/") == 0 && strings.HasPrefix(path, "/users/domains/"):
		return domainCreateEnvelopeSchema{}
	case method == http.MethodGet && strings.HasPrefix(path, "/orgs/{slug}/domains/") && strings.Count(strings.TrimPrefix(path, "/orgs/{slug}/domains/"), "/") == 0:
		return domainCreateEnvelopeSchema{}
	default:
		return nil
	}
}

func appendDomainTokenDescription(description string) string {
	const note = " The verification_token is the public TXT ownership challenge at _verify.{domain}; it is not a credential and is returned to the owner."
	if strings.Contains(description, "verification_token is the public TXT ownership challenge") {
		return description
	}
	return strings.TrimSpace(description + note)
}

func operationInputSchema(method, path string) map[string]interface{} {
	if strings.EqualFold(method, http.MethodPost) && isCustomDomainAPIPath(path) {
		switch {
		case isDomainCollectionPath(path):
			return map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{"domain": map[string]interface{}{"type": "string", "minLength": 1}},
				"required":   []string{"domain"}, "additionalProperties": false,
			}
		case strings.HasSuffix(path, "/target"):
			return map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"target": map[string]interface{}{
						"type": "object", "nullable": true,
						"description": "IDEA.md declares no domain-targetable resource type, so this project selects the owner's main namespace. IDs are JSON strings.",
						"properties": map[string]interface{}{
							"type": map[string]interface{}{"type": "string", "minLength": 1},
							"id":   map[string]interface{}{"type": "string", "minLength": 1},
						},
						"required": []string{"type", "id"}, "additionalProperties": false,
					},
				},
				"required": []string{"target"}, "additionalProperties": false,
			}
		case strings.HasSuffix(path, "/subdomains"):
			return booleanDomainRequestSchema("cover_subdomains")
		case strings.HasSuffix(path, "/web"):
			return booleanDomainRequestSchema("web_enabled")
		case strings.HasSuffix(path, "/ssl"):
			return map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"challenge": map[string]interface{}{"type": "string", "enum": []string{"auto", "http-01", "tls-alpn-01", "dns-01"}},
					"provider":  map[string]interface{}{"type": "string"},
					"credentials": map[string]interface{}{
						"type": "object", "additionalProperties": map[string]interface{}{"type": "string"},
						"writeOnly": true, "description": "DNS-01 provider credentials; accepted only in this request and never returned.",
					},
				},
				"additionalProperties": false,
			}
		}
	}
	if strings.EqualFold(method, http.MethodPatch) && path == "/server/admin/metrics" {
		properties := map[string]interface{}{}
		for _, name := range []string{"enabled", "root_enabled", "include_system", "include_runtime", "allow_unauthenticated", "loki_enabled", "loki_debug"} {
			properties[name] = map[string]interface{}{"type": "boolean"}
		}
		for _, name := range []string{"prometheus_token", "grafana_token", "loki_token", "loki_push_token", "loki_username", "loki_password"} {
			properties[name] = map[string]interface{}{"type": "string", "writeOnly": true}
		}
		properties["loki_url"] = map[string]interface{}{"type": "string", "format": "uri"}
		properties["loki_tenant"] = map[string]interface{}{"type": "string", "maxLength": 2048}
		properties["loki_environment"] = map[string]interface{}{"type": "string", "maxLength": 2048}
		return map[string]interface{}{"type": "object", "properties": properties, "additionalProperties": false}
	}
	if strings.EqualFold(method, http.MethodPost) && path == "/users/tokens" {
		return map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"name": map[string]interface{}{"type": "string", "minLength": 1},
				"scope": map[string]interface{}{
					"type": "string", "enum": []string{"global", "read-write", "read"}, "default": "global",
				},
				"expires_in_days": map[string]interface{}{"type": "integer", "minimum": 0},
			},
			"required":             []string{"name"},
			"additionalProperties": true,
		}
	}
	if strings.EqualFold(method, http.MethodPost) && strings.HasPrefix(path, "/server/auth/ldap/") {
		if strings.HasSuffix(path, "/exchange") {
			return map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"request_id": map[string]interface{}{"type": "string", "minLength": 43, "maxLength": 43},
					"code":       map[string]interface{}{"type": "string", "minLength": 43, "maxLength": 43},
				},
				"required":             []string{"request_id"},
				"additionalProperties": false,
			}
		}
		return map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"username": map[string]interface{}{"type": "string", "minLength": 1, "maxLength": 256},
				"password": map[string]interface{}{"type": "string", "minLength": 1, "maxLength": 1024},
			},
			"required":             []string{"username", "password"},
			"additionalProperties": false,
		}
	}
	properties := map[string]interface{}{}
	required := []string{}
	for _, part := range strings.Split(path, "/") {
		if len(part) > 2 && part[0] == '{' && part[len(part)-1] == '}' {
			name := part[1 : len(part)-1]
			properties[name] = map[string]interface{}{"type": "string"}
			required = append(required, name)
		}
	}
	return map[string]interface{}{"type": "object", "properties": properties, "required": required, "additionalProperties": true}
}
