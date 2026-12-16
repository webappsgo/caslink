package graphql

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
)

// QueryHandler handles GraphQL queries
func QueryHandler(resolver *Resolver) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		lang := i18n.LangFromContext(r.Context())
		var req struct {
			Query         string                 `json:"query"`
			OperationName string                 `json:"operationName"`
			Variables     map[string]interface{} `json:"variables"`
		}

		switch r.Method {
		case http.MethodGet:
			req.Query = r.URL.Query().Get("query")
			req.OperationName = r.URL.Query().Get("operationName")
			if variables := r.URL.Query().Get("variables"); variables != "" {
				if err := json.Unmarshal([]byte(variables), &req.Variables); err != nil || req.Variables == nil {
					respondError(w, lang, "invalid_variables", http.StatusBadRequest, "BAD_REQUEST")
					return
				}
			}
			if req.Query == "" {
				respondError(w, lang, "missing_query", http.StatusBadRequest, "BAD_REQUEST")
				return
			}
		case http.MethodPost:
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				respondError(w, lang, "invalid_request_body", http.StatusBadRequest, "BAD_REQUEST")
				return
			}
		default:
			w.Header().Set("Allow", "GET, POST")
			respondError(w, lang, "method_not_allowed", http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
			return
		}
		if result, ok := introspectionResponse(req.Query, lang); ok {
			writeGraphQLResponse(w, result)
			return
		}
		doc, err := parseDocument(req.Query)
		if err != nil {
			if strings.HasPrefix(strings.TrimSpace(req.Query), "mutation") {
				writeGraphQLFailure(w, http.StatusOK, i18n.T(lang, "graphql.errors.query_only"), "GRAPHQL_VALIDATION_ERROR")
				return
			}
			writeGraphQLResponse(w, resolver.Execute(r, req.Query, req.Variables))
			return
		}
		if doc.operation != "query" {
			writeGraphQLFailure(w, http.StatusOK, i18n.T(lang, "graphql.errors.query_only"), "GRAPHQL_VALIDATION_ERROR")
			return
		}
		if req.OperationName != "" && doc.name != req.OperationName {
			writeGraphQLFailure(w, http.StatusOK, i18n.T(lang, "graphql.errors.operation_name_mismatch"), "GRAPHQL_VALIDATION_ERROR")
			return
		}

		writeGraphQLResponse(w, resolver.Execute(r, req.Query, req.Variables))
	}
}

func writeGraphQLResponse(w http.ResponseWriter, result map[string]interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = jsonutil.Write(w, result)
}

func writeGraphQLFailure(w http.ResponseWriter, status int, message, code string) {
	writeGraphQLResponseWithStatus(w, status, map[string]interface{}{
		"data": nil,
		"errors": []map[string]interface{}{{
			"message":    message,
			"extensions": map[string]interface{}{"code": code, "status": status},
		}},
	})
}

func writeGraphQLResponseWithStatus(w http.ResponseWriter, status int, result map[string]interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = jsonutil.Write(w, result)
}

// respondError sends an error response
func respondError(w http.ResponseWriter, lang, key string, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = jsonutil.Write(w, map[string]interface{}{"ok": false, "error": code, "message": i18n.T(lang, "graphql.errors."+key)})
}
