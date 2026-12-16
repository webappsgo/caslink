package graphql

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/common/i18n"
)

func TestGetThemeValidatesRequestBeforeConfiguration(t *testing.T) {
	tests := []struct {
		name, requested, configured, want string
	}{
		{"requested wins", ThemeLight, ThemeAuto, ThemeLight},
		{"invalid request uses configured", "blue", ThemeAuto, ThemeAuto},
		{"invalid values use default", "blue", "blue", ThemeDark},
		{"configured fallback", "", ThemeLight, ThemeLight},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := GetTheme(test.requested, test.configured); got != test.want {
				t.Fatalf("GetTheme(%q, %q) = %q, want %q", test.requested, test.configured, got, test.want)
			}
		})
	}
}

func TestQueryHandlerRejectsMalformedBodyAndExecutesReadQuery(t *testing.T) {
	resolver, _ := newTestResolver(t)
	handler := QueryHandler(resolver)
	invalid := httptest.NewRecorder()
	handler(invalid, httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader("{")))
	if invalid.Code != http.StatusBadRequest || !strings.Contains(invalid.Header().Get("Content-Type"), "application/json") || !strings.Contains(invalid.Body.String(), `"ok": false`) || !strings.Contains(invalid.Body.String(), `"error": "BAD_REQUEST"`) || !strings.Contains(invalid.Body.String(), "Invalid request body") {
		t.Fatalf("invalid body response = %d %s %s", invalid.Code, invalid.Header().Get("Content-Type"), invalid.Body.String())
	}
	valid := httptest.NewRecorder()
	handler(valid, httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"query { version { version } }"}`)))
	if valid.Code != http.StatusOK || !strings.Contains(valid.Header().Get("Content-Type"), "application/json") || !strings.Contains(valid.Body.String(), `"data"`) {
		t.Fatalf("query response = %d %s %s", valid.Code, valid.Header().Get("Content-Type"), valid.Body.String())
	}
}

func TestQueryHandlerSupportsGETQueriesAndRejectsMutations(t *testing.T) {
	resolver, _ := newTestResolver(t)
	handler := QueryHandler(resolver)

	query := httptest.NewRecorder()
	handler(query, httptest.NewRequest(http.MethodGet, "/api/v1/server/graphql?query=query%20%7B%20version%20%7B%20version%20%7D%20%7D", nil))
	if query.Code != http.StatusOK || !strings.Contains(query.Header().Get("Content-Type"), "application/json") || !strings.Contains(query.Body.String(), `"data"`) {
		t.Fatalf("GET query response = %d %s %s", query.Code, query.Header().Get("Content-Type"), query.Body.String())
	}
	namedQuery := httptest.NewRecorder()
	handler(namedQuery, httptest.NewRequest(http.MethodGet, "/api/v1/server/graphql?query=query%20VersionCheck%20%7B%20version%20%7B%20version%20%7D%20%7D&operationName=VersionCheck", nil))
	if namedQuery.Code != http.StatusOK || !strings.Contains(namedQuery.Body.String(), `"data"`) {
		t.Fatalf("named GET query response = %d %s", namedQuery.Code, namedQuery.Body.String())
	}
	wrongOperationName := httptest.NewRecorder()
	handler(wrongOperationName, httptest.NewRequest(http.MethodGet, "/api/v1/server/graphql?query=query%20VersionCheck%20%7B%20version%20%7B%20version%20%7D%20%7D&operationName=WrongName", nil))
	if wrongOperationName.Code != http.StatusOK || !strings.Contains(wrongOperationName.Body.String(), "operationName does not match") || !strings.Contains(wrongOperationName.Body.String(), `"GRAPHQL_VALIDATION_ERROR"`) {
		t.Fatalf("mismatched operationName response = %d %s", wrongOperationName.Code, wrongOperationName.Body.String())
	}

	mutation := httptest.NewRecorder()
	handler(mutation, httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"mutation { deleteURL(code: \"x\") }"}`)))
	if mutation.Code != http.StatusOK || !strings.Contains(mutation.Body.String(), "GraphQL supports query operations only") || !strings.Contains(mutation.Body.String(), `"GRAPHQL_VALIDATION_ERROR"`) {
		t.Fatalf("POST mutation response = %d %s", mutation.Code, mutation.Body.String())
	}

	invalidVariables := httptest.NewRecorder()
	handler(invalidVariables, httptest.NewRequest(http.MethodGet, "/api/v1/server/graphql?query=%7B%20version%20%7B%20version%20%7D%20%7D&variables=not-json", nil))
	if invalidVariables.Code != http.StatusBadRequest || !strings.Contains(invalidVariables.Body.String(), "Invalid variables") {
		t.Fatalf("invalid GET variables response = %d %s", invalidVariables.Code, invalidVariables.Body.String())
	}
}

func TestGraphQLExecutionErrorsAreLocalizedAndCoded(t *testing.T) {
	resolver, _ := newTestResolver(t)
	handler := i18n.LanguageMiddleware(QueryHandler(resolver))
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql?lang=es", strings.NewReader(`{"query":"{ missingField }"}`))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	body := recorder.Body.String()
	if recorder.Code != http.StatusOK || !strings.Contains(body, "Campo de consulta desconocido: missingField.") || !strings.Contains(body, `"code": "GRAPHQL_EXECUTION_ERROR"`) {
		t.Fatalf("localized GraphQL error = %d %s", recorder.Code, body)
	}
}

func TestSchemaExposesQueriesWithoutMutations(t *testing.T) {
	schema := GetSchema("en")
	if GetSchema("es") == schema {
		t.Fatal("schema field descriptions do not use the requested language")
	}
	if !strings.Contains(schema, "type Query {") {
		t.Fatal("schema is missing the Query type")
	}
	for _, forbidden := range []string{"type Mutation", "createURL", "updateURL", "deleteURL", "CreateURLInput", "UpdateURLInput", "urls(limit:"} {
		if strings.Contains(schema, forbidden) {
			t.Errorf("query-only schema contains %q", forbidden)
		}
	}
}

func TestQueryHandlerSupportsUnauthenticatedSchemaIntrospection(t *testing.T) {
	resolver, _ := newTestResolver(t)
	handler := QueryHandler(resolver)
	query := `query IntrospectionQuery { __schema { queryType { name fields { name description type { kind name ofType { kind name } } } } types { kind name } directives { name } }`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"`+query+`"}`))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	body := response.Body.String()
	for _, want := range []string{`"__schema"`, `"queryType"`, `"name": "Query"`, `"health"`, `"version"`, `"url"`} {
		if response.Code != http.StatusOK || !strings.Contains(body, want) {
			t.Errorf("introspection response missing %q: %d %s", want, response.Code, body)
		}
	}
}
