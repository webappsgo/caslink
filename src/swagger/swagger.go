package swagger

import (
	"embed"
	"html/template"
	"io/fs"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/config"
)

//go:embed static
var staticFiles embed.FS

// StaticHandler serves embedded Swagger UI vendor assets at /server/docs/swagger/static/*.
func StaticHandler() http.Handler {
	sub, err := fs.Sub(staticFiles, "static")
	if err != nil {
		panic("swagger: failed to sub static FS: " + err.Error())
	}
	return http.StripPrefix("/server/docs/swagger/static/", http.FileServer(http.FS(sub)))
}

// Handler serves the Swagger UI. version is the app version (shown as the spec
// info.version); apiBasePath is the config-driven API mount prefix (e.g.
// "/api/v1", PART 14) used to locate the OpenAPI spec JSON.
func Handler(version, apiBasePath string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		lang := i18n.LangFromContext(r.Context())
		// Detect theme from query param or default to dark
		theme := r.URL.Query().Get("theme")
		if theme == "" {
			theme = "dark"
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)

		tmpl := template.Must(template.New("swagger").Parse(swaggerUITemplate))
		data := map[string]interface{}{
			"Version": version,
			"Theme":   theme,
			"Lang":    lang,
			"Dir":     i18n.T(lang, "meta.direction"),
			"Title":   i18n.Tf(lang, "swagger.title", "app_name", "Caslink"),
			"SpecURL": apiBasePath + "/server/swagger?lang=" + lang,
		}
		_ = tmpl.Execute(w, data)
	}
}

// SpecHandler serves the OpenAPI specification JSON. apiBasePath is the
// config-driven API mount prefix used as the OpenAPI servers URL (PART 14).
func SpecHandler(version, apiBasePath string, routers ...chi.Routes) http.HandlerFunc {
	var routes chi.Routes
	if len(routers) > 0 {
		routes = routers[0]
	}
	return SpecHandlerWithRoutes(version, apiBasePath, "administration", routes)
}

// SpecHandlerWithRoutes serves the OpenAPI document and uses the same
// operation registry and configured operator path as MCP.
func SpecHandlerWithRoutes(version, apiBasePath, adminPath string, routes chi.Routes, configs ...*config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		lang := i18n.LangFromContext(r.Context())
		spec := generateOpenAPISpec(version, apiBasePath)
		if len(configs) > 0 && configs[0] != nil {
			if serverURL := config.BuildURL(r, "", configs[0]); serverURL != "" {
				spec["servers"] = []map[string]interface{}{{
					"url":         serverURL,
					"description": "Versioned API",
				}}
			} else {
				delete(spec, "servers")
			}
		}
		if routes != nil {
			operations := MountedOpenAPIOperations(routes, apiBasePath, adminPath)
			if len(configs) > 0 && configs[0] != nil {
				operations = filterProviderOperations(operations, configs[0])
			}
			if len(configs) > 0 && configs[0] != nil && !hasBackchannelLogoutProvider(configs[0]) {
				filtered := operations[:0]
				for _, operation := range operations {
					if !strings.HasSuffix(operation.Path, "/backchannel-logout") {
						filtered = append(filtered, operation)
					}
				}
				operations = filtered
			}
			AddOperations(spec, operations)
		}
		localizeOpenAPISpec(spec, lang)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = jsonutil.Write(w, spec)
	}
}

func filterProviderOperations(operations []Operation, cfg *config.ServerConfig) []Operation {
	conditions := map[string]bool{
		"OIDC provider {provider} enabled":         false,
		"LDAP provider {provider} enabled":         false,
		"at least one LDAP provider enabled":       false,
		"SAML provider {provider} enabled":         false,
		"at least one SAML provider enabled":       false,
		"any OIDC, LDAP, or SAML provider enabled": false,
	}
	if cfg == nil {
		return operations
	}
	for _, provider := range cfg.Server.Auth.OIDC.Providers {
		conditions["OIDC provider {provider} enabled"] = conditions["OIDC provider {provider} enabled"] || cfg.Server.Auth.OIDC.Enabled && provider.IsEnabled()
	}
	for _, provider := range cfg.Server.Auth.LDAP.Providers {
		conditions["LDAP provider {provider} enabled"] = conditions["LDAP provider {provider} enabled"] || cfg.Server.Auth.LDAP.Enabled && provider.IsEnabled()
	}
	for _, provider := range cfg.Server.Auth.SAML.Providers {
		conditions["SAML provider {provider} enabled"] = conditions["SAML provider {provider} enabled"] || cfg.Server.Auth.SAML.Enabled && provider.IsEnabled()
	}
	conditions["at least one LDAP provider enabled"] = conditions["LDAP provider {provider} enabled"]
	conditions["at least one SAML provider enabled"] = conditions["SAML provider {provider} enabled"]
	conditions["any OIDC, LDAP, or SAML provider enabled"] = conditions["OIDC provider {provider} enabled"] || conditions["LDAP provider {provider} enabled"] || conditions["SAML provider {provider} enabled"]
	filtered := operations[:0]
	for _, operation := range operations {
		if enabled, conditional := conditions[operation.MountedWhen]; conditional && !enabled {
			continue
		}
		filtered = append(filtered, operation)
	}
	return filtered
}

func hasBackchannelLogoutProvider(cfg *config.ServerConfig) bool {
	if cfg == nil || !cfg.Server.Auth.OIDC.Enabled {
		return false
	}
	for _, provider := range cfg.Server.Auth.OIDC.Providers {
		if provider.IsEnabled() && provider.BackchannelLogout {
			return true
		}
	}
	return false
}

func localizeOpenAPISpec(spec map[string]interface{}, lang string) {
	if info, ok := spec["info"].(map[string]interface{}); ok {
		info["title"] = i18n.T(lang, "swagger.openapi_title")
		info["description"] = i18n.T(lang, "swagger.openapi_description")
	}
	if servers, ok := spec["servers"].([]map[string]interface{}); ok {
		for _, server := range servers {
			server["description"] = i18n.T(lang, "swagger.versioned_api")
		}
	}
	paths, _ := spec["paths"].(map[string]interface{})
	for path, rawPath := range paths {
		methods, _ := rawPath.(map[string]interface{})
		for method, rawOperation := range methods {
			operation, ok := rawOperation.(map[string]interface{})
			if !ok {
				continue
			}
			action := i18n.T(lang, "swagger.operation_actions."+strings.ToLower(method))
			summary := i18n.Tf(lang, "swagger.operation_summary", "action", action, "path", path)
			description := i18n.Tf(lang, "swagger.operation_description", "action", action, "path", path)
			if path == "/server/mcp" || path == "/api/mcp" || path == "/mcp" {
				description = i18n.T(lang, "swagger.mcp_description")
			}
			operation["summary"] = summary
			operation["description"] = description
			operation["x-description"] = description
			if parameters, ok := operation["parameters"].([]map[string]interface{}); ok {
				for _, parameter := range parameters {
					name, _ := parameter["name"].(string)
					parameter["description"] = i18n.Tf(lang, "swagger.parameter_description", "name", name)
					if schema, ok := parameter["schema"].(map[string]interface{}); ok {
						localizeSchema(lang, schema, name)
					}
				}
			}
			if schema, ok := operation["x-caslink-input-schema"].(map[string]interface{}); ok {
				localizeSchema(lang, schema, "request")
			}
			if requestBody, ok := operation["requestBody"].(map[string]interface{}); ok {
				if content, ok := requestBody["content"].(map[string]interface{}); ok {
					if media, ok := content["application/json"].(map[string]interface{}); ok {
						if schema, ok := media["schema"].(map[string]interface{}); ok {
							localizeSchema(lang, schema, "request")
						}
					}
				}
			}
			responses, _ := operation["responses"].(map[string]interface{})
			for _, rawResponse := range responses {
				response, _ := rawResponse.(map[string]interface{})
				if _, exists := response["description"]; exists {
					response["description"] = i18n.T(lang, "swagger.response_description")
				}
				if content, ok := response["content"].(map[string]interface{}); ok {
					if media, ok := content["application/json"].(map[string]interface{}); ok {
						if schema, ok := media["schema"].(map[string]interface{}); ok {
							localizeSchema(lang, schema, "response")
						}
					}
				}
			}
		}
	}
}

func localizeSchema(lang string, schema map[string]interface{}, field string) {
	schema["description"] = i18n.Tf(lang, "swagger.schema_field_description", "field", field)
	if properties, ok := schema["properties"].(map[string]interface{}); ok {
		for name, rawProperty := range properties {
			if property, ok := rawProperty.(map[string]interface{}); ok {
				localizeSchema(lang, property, name)
			}
		}
	}
	if items, ok := schema["items"].(map[string]interface{}); ok {
		localizeSchema(lang, items, field+" item")
	}
}

// AddOperations publishes the exact registry used by MCP as OpenAPI paths.
func AddOperations(spec map[string]interface{}, operations []Operation) {
	paths, ok := spec["paths"].(map[string]interface{})
	if !ok {
		paths = map[string]interface{}{}
		spec["paths"] = paths
	}
	for _, op := range operations {
		pathItem, _ := paths[op.Path].(map[string]interface{})
		if pathItem == nil {
			pathItem = map[string]interface{}{}
			paths[op.Path] = pathItem
		}
		method := strings.ToLower(op.Method)
		definition, _ := pathItem[method].(map[string]interface{})
		if definition == nil {
			definition = map[string]interface{}{}
			pathItem[method] = definition
		}
		definition["operationId"] = op.ID
		definition["x-caslink-admin-only"] = op.AdminOnly
		definition["summary"] = op.Summary
		definition["description"] = op.Description
		definition["x-caslink-input-schema"] = op.InputSchema
		if op.MountedWhen != "" {
			definition["x-mounted-when"] = op.MountedWhen
		}
		if op.Primary != "" {
			definition["x-caslink-primary"] = op.Primary
		}
		if op.Message != "" {
			definition["x-caslink-message"] = op.Message
		}
		if op.Binary != "" {
			definition["x-caslink-binary"] = op.Binary
		}
		if op.Response != nil {
			responseSchema := schemaForModel(op.Response)
			status := op.ResponseStatus
			if status == 0 {
				status = http.StatusOK
			}
			definition["responses"] = map[string]interface{}{
				strconv.Itoa(status): map[string]interface{}{
					"description": "Successful response",
					"content": map[string]interface{}{
						"application/json": map[string]interface{}{"schema": responseSchema},
					},
				},
			}
		}
		if op.Auth != "" {
			definition["x-caslink-auth"] = op.Auth
		}
		if len(op.Servers) > 0 {
			definition["servers"] = op.Servers
		}
		if _, exists := definition["requestBody"]; !exists && op.Method != http.MethodGet {
			definition["requestBody"] = map[string]interface{}{
				"required": false,
				"content":  map[string]interface{}{"application/json": map[string]interface{}{"schema": op.InputSchema}},
			}
		}
		if _, exists := definition["parameters"]; !exists {
			parameters := make([]map[string]interface{}, 0)
			properties, _ := op.InputSchema["properties"].(map[string]interface{})
			names := make([]string, 0, len(properties))
			for name := range properties {
				names = append(names, name)
			}
			sort.Strings(names)
			required := make(map[string]bool)
			if keys, ok := op.InputSchema["required"].([]string); ok {
				for _, key := range keys {
					required[key] = true
				}
			}
			for _, name := range names {
				schema := properties[name]
				if strings.Contains(op.Path, "{"+name+"}") {
					parameters = append(parameters, map[string]interface{}{"name": name, "in": "path", "required": true, "schema": schema})
				} else if op.Method == http.MethodGet || op.Method == http.MethodDelete {
					parameters = append(parameters, map[string]interface{}{"name": name, "in": "query", "required": required[name], "schema": schema})
				}
			}
			if len(parameters) > 0 {
				definition["parameters"] = parameters
			}
		}
		if _, exists := definition["responses"]; !exists {
			definition["responses"] = map[string]interface{}{"200": map[string]interface{}{"description": "API response"}}
		}
	}
}

// generateOpenAPISpec generates the OpenAPI 3.0 specification
func generateOpenAPISpec(version, apiBasePath string) map[string]interface{} {
	return map[string]interface{}{
		"openapi": "3.0.0",
		"info": map[string]interface{}{
			"title":       "Caslink API",
			"description": "Self-Hosted URL Shortener API",
			"version":     version,
			"contact": map[string]interface{}{
				"name": "webappsgo",
				"url":  "https://github.com/webappsgo/caslink",
			},
			"license": map[string]interface{}{
				"name": "MIT",
				"url":  "https://github.com/webappsgo/caslink/blob/main/LICENSE.md",
			},
		},
		"servers": []map[string]interface{}{{
			"url":         apiBasePath,
			"description": "Versioned API",
		}},
		"paths": map[string]interface{}{},
	}
}

const swaggerUITemplate = `<!DOCTYPE html>
<html lang="{{.Lang}}" dir="{{.Dir}}">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{{.Title}}</title>
    <link rel="stylesheet" href="/server/docs/swagger/static/swagger-ui.css">
    <style>
        html { box-sizing: border-box; overflow: -moz-scrollbars-vertical; overflow-y: scroll; }
        *, *:before, *:after { box-sizing: inherit; }
        body { margin: 0; padding: 0; }
        {{if eq .Theme "dark"}}
        {{template "darkTheme"}}
        {{else}}
        {{template "lightTheme"}}
        {{end}}
    </style>
</head>
<body>
    <div id="swagger-ui"></div>
    <script src="/server/docs/swagger/static/swagger-ui-bundle.js"></script>
    <script>
        window.onload = function() {
            SwaggerUIBundle({
                url: "{{.SpecURL}}",
                dom_id: '#swagger-ui',
                deepLinking: true,
                presets: [
                    SwaggerUIBundle.presets.apis,
                    SwaggerUIBundle.SwaggerUIStandalonePreset
                ],
                layout: "BaseLayout"
            });
        };
    </script>
</body>
</html>

{{define "darkTheme"}}
.swagger-ui { background: #282a36; }
.swagger-ui .topbar { background: #1e1f29; }
.swagger-ui .info .title { color: #f8f8f2; }
.swagger-ui .opblock-tag { color: #f8f8f2; }
.swagger-ui .opblock.opblock-get { background: rgba(139, 233, 253, 0.1); border-color: #8be9fd; }
.swagger-ui .opblock.opblock-post { background: rgba(80, 250, 123, 0.1); border-color: #50fa7b; }
.swagger-ui .opblock.opblock-put { background: rgba(255, 184, 108, 0.1); border-color: #ffb86c; }
.swagger-ui .opblock.opblock-delete { background: rgba(255, 85, 85, 0.1); border-color: #ff5555; }
{{end}}

{{define "lightTheme"}}
.swagger-ui { background: #ffffff; }
.swagger-ui .topbar { background: #f5f5f5; border-bottom: 1px solid #e0e0e0; }
{{end}}`
