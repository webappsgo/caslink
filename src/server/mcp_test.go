package server

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/swagger"
)

func TestMCPRequiresBearerBeforeProtocolValidation(t *testing.T) {
	s := &Server{config: config.DefaultConfig(), router: chi.NewRouter()}
	handler := s.mcpHandler("/api/v1", nil)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/mcp", strings.NewReader("invalid"))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if rec.Header().Get("WWW-Authenticate") == "" {
		t.Fatal("missing WWW-Authenticate challenge")
	}
	if !strings.Contains(rec.Body.String(), `"jsonrpc": "2.0"`) {
		t.Fatalf("response is not a JSON-RPC error: %s", rec.Body.String())
	}
}

func TestMCPToolsListAndCallUseRegisteredHandlers(t *testing.T) {
	router := chi.NewRouter()
	router.Get("/api/v1/urls/{code}", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"data":{"code":"` + chi.URLParam(r, "code") + `"}}`))
	})
	operatorToken := "mcp-test-token"
	hash := sha256.Sum256([]byte(operatorToken))
	s := &Server{config: config.DefaultConfig(), router: router, operatorTokenHash: hash[:]}
	handler := s.mcpHandler("/api/v1", nil)

	listBody := `{"jsonrpc":"2.0","id":1,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`
	list := httptest.NewRequest(http.MethodPost, "/api/v1/server/mcp", strings.NewReader(listBody))
	list.Header.Set("Authorization", "Bearer "+operatorToken)
	list.Header.Set("MCP-Protocol-Version", "2026-07-28")
	list.Header.Set("Mcp-Method", "tools/list")
	listResponse := httptest.NewRecorder()
	handler.ServeHTTP(listResponse, list)
	if listResponse.Code != http.StatusOK {
		t.Fatalf("tools/list status = %d: %s", listResponse.Code, listResponse.Body.String())
	}
	if !strings.Contains(listResponse.Body.String(), `"name": "getUrlsCode"`) {
		t.Fatalf("tools/list omitted registered operation: %s", listResponse.Body.String())
	}

	callBody := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"getUrlsCode","arguments":{"code":"short"}},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`
	call := httptest.NewRequest(http.MethodPost, "/api/v1/server/mcp", strings.NewReader(callBody))
	call.Header.Set("Authorization", "Bearer "+operatorToken)
	call.Header.Set("MCP-Protocol-Version", "2026-07-28")
	call.Header.Set("Mcp-Method", "tools/call")
	call.Header.Set("Mcp-Name", "getUrlsCode")
	callResponse := httptest.NewRecorder()
	handler.ServeHTTP(callResponse, call)
	if callResponse.Code != http.StatusOK {
		t.Fatalf("tools/call status = %d: %s", callResponse.Code, callResponse.Body.String())
	}
	var response map[string]any
	if err := json.Unmarshal(callResponse.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode tools/call: %v", err)
	}
	result, _ := response["result"].(map[string]any)
	content, _ := result["content"].([]any)
	var textResult string
	if len(content) > 0 {
		item, _ := content[0].(map[string]any)
		textResult, _ = item["text"].(string)
	}
	if result["isError"] == true || !strings.Contains(textResult, `"code":"short"`) {
		t.Fatalf("tools/call did not dispatch through the registered handler: %s", callResponse.Body.String())
	}
}

func TestMCPTokenScopesFilterTools(t *testing.T) {
	read := &service.TokenRecord{OwnerType: "user", Scope: "read"}
	readWrite := &service.TokenRecord{OwnerType: "user", Scope: "read-write"}
	admin := &service.TokenRecord{OwnerType: "admin", Scope: "global"}
	readOperation := swagger.Operation{Method: http.MethodGet}
	writeOperation := swagger.Operation{Method: http.MethodPost}
	deleteOperation := swagger.Operation{Method: http.MethodDelete}
	adminOperation := swagger.Operation{Method: http.MethodGet, AdminOnly: true}
	if !mcpCanCall(read, readOperation) || mcpCanCall(read, writeOperation) {
		t.Fatal("read scope did not limit tools to GET")
	}
	if !mcpCanCall(readWrite, writeOperation) || mcpCanCall(readWrite, deleteOperation) || mcpCanCall(readWrite, adminOperation) {
		t.Fatal("read-write scope allowed delete or operator tools")
	}
	if mcpCanCall(readWrite, swagger.Operation{Method: http.MethodTrace}) {
		t.Fatal("read-write scope allowed an unsupported HTTP method")
	}
	if !mcpCanCall(admin, adminOperation) {
		t.Fatal("operator token could not see operator tools")
	}
}
