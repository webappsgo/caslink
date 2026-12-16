package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/swagger"
)

const mcpProtocolVersion = "2026-07-28"

type mcpEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
	Meta    map[string]any  `json:"_meta"`
}

type mcpParams struct {
	Name      string         `json:"name"`
	URI       string         `json:"uri"`
	Arguments map[string]any `json:"arguments"`
}

func (s *Server) mcpHandler(apiPath string, tokenService *service.TokenService) http.Handler {
	validated := BearerAuthMiddlewareWithOperatorSource(tokenService, s.operatorHashSnapshot)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.serveMCP(w, r, apiPath)
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID := readMCPRequestID(r)
		r = r.WithContext(service.WithAuditSource(r.Context(), "mcp"))
		if r.Method != http.MethodPost {
			mcpErrorWithID(w, http.StatusMethodNotAllowed, -32600, "Only POST is supported", nil, requestID)
			return
		}
		if !s.mcpOriginAllowed(r) {
			mcpErrorWithID(w, http.StatusForbidden, -32003, "Origin is not allowed", nil, requestID)
			return
		}
		captured := newMCPResponseRecorder()
		validated.ServeHTTP(captured, r)
		if captured.statusCode == http.StatusUnauthorized {
			for key, values := range captured.header {
				for _, value := range values {
					w.Header().Add(key, value)
				}
			}
			mcpErrorWithID(w, http.StatusUnauthorized, -32001, "A valid Bearer token is required", nil, requestID)
			return
		}
		for key, values := range captured.header {
			for _, value := range values {
				w.Header().Add(key, value)
			}
		}
		status := captured.statusCode
		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
		_, _ = w.Write(captured.body.Bytes())
	})
}

func readMCPRequestID(r *http.Request) json.RawMessage {
	if r.Body == nil || r.Body == http.NoBody {
		return nil
	}
	prefix, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
	r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(prefix), r.Body))
	var envelope struct {
		ID json.RawMessage `json:"id"`
	}
	if json.Unmarshal(prefix, &envelope) != nil {
		return nil
	}
	return envelope.ID
}

func (s *Server) serveMCP(w http.ResponseWriter, r *http.Request, apiPath string) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		mcpError(w, http.StatusBadRequest, -32700, "Request body is invalid or too large", nil)
		return
	}
	var req mcpEnvelope
	if err := json.Unmarshal(body, &req); err != nil || req.JSONRPC != "2.0" || req.Method == "" {
		mcpError(w, http.StatusBadRequest, -32700, "Invalid JSON-RPC request", nil)
		return
	}

	// Legacy clients always receive the supported revision error before modern
	// header validation, as required by the endpoint contract.
	if req.Method == "initialize" {
		mcpErrorWithID(w, http.StatusBadRequest, -32019, "Unsupported protocol version", map[string]any{"supported": []string{mcpProtocolVersion}}, req.ID)
		return
	}
	protocol := r.Header.Get("MCP-Protocol-Version")
	metaVersion, _ := req.Meta["io.modelcontextprotocol/protocolVersion"].(string)
	if metaVersion == "" {
		var metadata struct {
			Meta map[string]any `json:"_meta"`
		}
		if json.Unmarshal(req.Params, &metadata) == nil {
			metaVersion, _ = metadata.Meta["io.modelcontextprotocol/protocolVersion"].(string)
		}
	}
	if protocol != "" && protocol != mcpProtocolVersion {
		mcpErrorWithID(w, http.StatusBadRequest, -32019, "Unsupported protocol version", map[string]any{"supported": []string{mcpProtocolVersion}}, req.ID)
		return
	}
	if protocol == "" || metaVersion != protocol || r.Header.Get("Mcp-Method") != req.Method {
		mcpErrorWithID(w, http.StatusBadRequest, -32020, "MCP headers do not match the request", nil, req.ID)
		return
	}

	if req.Method == "tools/call" {
		var params mcpParams
		if json.Unmarshal(req.Params, &params) != nil || params.Name == "" {
			mcpErrorWithID(w, http.StatusBadRequest, -32602, "Invalid tool parameters", nil, req.ID)
			return
		}
		if decoded, decodeErr := decodeMCPName(r.Header.Get("Mcp-Name")); decodeErr != nil || decoded != params.Name {
			mcpErrorWithID(w, http.StatusBadRequest, -32020, "MCP name header does not match the request", nil, req.ID)
			return
		}
		s.mcpToolCall(w, r, req.ID, apiPath, params)
		return
	}
	if req.Method == "resources/read" || req.Method == "prompts/get" {
		var params mcpParams
		if json.Unmarshal(req.Params, &params) != nil {
			mcpErrorWithID(w, http.StatusBadRequest, -32602, "Invalid resource or prompt parameters", nil, req.ID)
			return
		}
		name := params.URI
		if req.Method == "prompts/get" {
			name = params.Name
		}
		decoded, decodeErr := decodeMCPName(r.Header.Get("Mcp-Name"))
		if decodeErr != nil || decoded != name {
			mcpErrorWithID(w, http.StatusBadRequest, -32020, "MCP name header does not match the request", nil, req.ID)
			return
		}
	}

	switch req.Method {
	case "tools/list":
		record, _ := r.Context().Value(bearerContextKey).(*service.TokenRecord)
		tools := make([]map[string]any, 0)
		for _, op := range swagger.Operations(s.router, apiPath, s.config.Server.AdminPath) {
			if !mcpCanCall(record, op) {
				continue
			}
			annotations := map[string]bool{"readOnlyHint": op.Method == http.MethodGet, "destructiveHint": op.Method == http.MethodDelete, "idempotentHint": op.Method == http.MethodPut || op.Method == http.MethodDelete}
			tools = append(tools, map[string]any{"name": op.ID, "description": op.Description, "inputSchema": op.InputSchema, "annotations": annotations})
		}
		mcpResult(w, req.ID, map[string]any{"tools": tools})
	case "tools/call":
		// Handled above to validate the required name header.
	default:
		mcpErrorWithID(w, http.StatusNotFound, -32601, "Method not found", nil, req.ID)
	}
}

func (s *Server) mcpToolCall(w http.ResponseWriter, r *http.Request, id json.RawMessage, apiPath string, params mcpParams) {
	var operation *swagger.Operation
	record, _ := r.Context().Value(bearerContextKey).(*service.TokenRecord)
	for _, candidate := range swagger.Operations(s.router, apiPath, s.config.Server.AdminPath) {
		if candidate.ID == params.Name {
			copy := candidate
			operation = &copy
			break
		}
	}
	if operation == nil {
		mcpErrorWithID(w, http.StatusNotFound, -32601, "Tool not found", nil, id)
		return
	}
	if !mcpCanCall(record, *operation) {
		mcpErrorWithID(w, http.StatusForbidden, -32003, "Token scope does not allow this tool", nil, id)
		return
	}

	path := operation.Path
	arguments := params.Arguments
	for key, value := range arguments {
		placeholder := "{" + key + "}"
		if strings.Contains(path, placeholder) {
			path = strings.ReplaceAll(path, placeholder, url.PathEscape(fmt.Sprint(value)))
		}
	}
	if strings.Contains(path, "{") {
		mcpErrorWithID(w, http.StatusBadRequest, -32602, "A required path argument is missing", nil, id)
		return
	}

	var requestBody io.Reader
	query := url.Values{}
	if operation.Method == http.MethodGet || operation.Method == http.MethodDelete {
		for key, value := range arguments {
			if !strings.Contains(operation.Path, "{"+key+"}") {
				query.Set(key, fmt.Sprint(value))
			}
		}
	} else if len(arguments) > 0 {
		bodyArguments := make(map[string]any, len(arguments))
		for key, value := range arguments {
			if !strings.Contains(operation.Path, "{"+key+"}") {
				bodyArguments[key] = value
			}
		}
		encoded, _ := json.Marshal(bodyArguments)
		requestBody = bytes.NewReader(encoded)
	}
	requestPath := strings.TrimRight(config.RequestBaseURL(r, s.config.Server.BaseURL), "/") + s.config.Server.APIBasePath() + path
	if query.Encode() != "" {
		requestPath += "?" + query.Encode()
	}
	innerContext := service.WithAuditSource(r.Context(), "mcp")
	inner, err := http.NewRequestWithContext(innerContext, operation.Method, requestPath, requestBody)
	if err != nil {
		mcpErrorWithID(w, http.StatusBadRequest, -32602, "Unable to construct API request", nil, id)
		return
	}
	inner.Header = r.Header.Clone()
	inner.Header.Del("Cookie")
	inner.Host = r.Host
	inner.RemoteAddr = r.RemoteAddr
	inner.Header.Set("Authorization", r.Header.Get("Authorization"))
	inner.Header.Set("Accept", "application/json")
	if requestBody != nil {
		inner.Header.Set("Content-Type", "application/json")
	}
	recorder := newMCPResponseRecorder()
	s.router.ServeHTTP(recorder, inner)
	var normal any
	if json.Unmarshal(recorder.body.Bytes(), &normal) != nil {
		normal = map[string]any{"ok": recorder.statusCode < 400, "message": recorder.body.String()}
	}
	encoded, _ := json.Marshal(normal)
	result := map[string]any{"content": []map[string]string{{"type": "text", "text": string(encoded)}}, "isError": recorder.statusCode >= 400}
	if recorder.statusCode >= 400 {
		mcpResult(w, id, result)
		return
	}
	mcpResult(w, id, result)
}

func mcpCanCall(record *service.TokenRecord, op swagger.Operation) bool {
	if record == nil || strings.EqualFold(record.Scope, "agent") {
		return false
	}
	admin := record.Operator || strings.EqualFold(record.OwnerType, "admin")
	if op.AdminOnly && !admin {
		return false
	}
	switch strings.ToLower(record.Scope) {
	case "read":
		return op.Method == http.MethodGet
	case "read-write":
		return !op.AdminOnly && (op.Method == http.MethodGet || op.Method == http.MethodPost ||
			op.Method == http.MethodPut || op.Method == http.MethodPatch)
	case "global", "":
		return true
	default:
		return false
	}
}

func (s *Server) mcpOriginAllowed(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	if s.isTorRequest(r) && origin == "http://"+s.torManager.OnionAddress() {
		return true
	}
	if s.isI2PRequest(r) && origin == "http://"+s.i2pManager.Status().EepsiteAddress {
		return true
	}
	if config.IsOwnOrigin(r, s.config, origin) {
		return true
	}
	originKey, ok := canonicalOrigin(origin)
	if !ok {
		return false
	}
	for _, allowed := range strings.Split(s.config.Web.CORS, ",") {
		allowed = strings.TrimSpace(allowed)
		if allowed != "" && allowed != "*" {
			if allowedKey, valid := canonicalOrigin(allowed); valid && originKey == allowedKey {
				return true
			}
		}
	}
	return false
}

func canonicalOrigin(raw string) (string, bool) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", false
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	host := strings.ToLower(parsed.Hostname())
	port := parsed.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	} else {
		number, portErr := strconv.Atoi(port)
		if portErr != nil || number < 1 || number > 65535 {
			return "", false
		}
		port = strconv.Itoa(number)
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return scheme + "://" + host + ":" + port, true
}

func decodeMCPName(value string) (string, error) {
	if strings.HasPrefix(value, "=?") {
		return new(mime.WordDecoder).Decode(value)
	}
	for _, r := range value {
		if r < 0x20 || r > 0x7e {
			return "", fmt.Errorf("MCP name header must be ASCII")
		}
	}
	return value, nil
}

func mcpError(w http.ResponseWriter, status int, code int, message string, data any) {
	mcpErrorWithID(w, status, code, message, data, nil)
}

func mcpErrorWithID(w http.ResponseWriter, status int, code int, message string, data any, id json.RawMessage) {
	errorBody := map[string]any{"code": code, "message": message}
	if data != nil {
		errorBody["data"] = data
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	var requestID any
	if len(id) > 0 {
		_ = json.Unmarshal(id, &requestID)
	}
	_ = jsonutil.Write(w, map[string]any{"jsonrpc": "2.0", "id": requestID, "error": errorBody})
}

func mcpResult(w http.ResponseWriter, id json.RawMessage, result any) {
	var requestID any
	if len(id) > 0 {
		_ = json.Unmarshal(id, &requestID)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = jsonutil.Write(w, map[string]any{"jsonrpc": "2.0", "id": requestID, "result": result})
}

type mcpResponseRecorder struct {
	header     http.Header
	statusCode int
	body       bytes.Buffer
}

func newMCPResponseRecorder() *mcpResponseRecorder {
	return &mcpResponseRecorder{header: make(http.Header)}
}

func (r *mcpResponseRecorder) Header() http.Header { return r.header }
func (r *mcpResponseRecorder) WriteHeader(code int) {
	if r.statusCode == 0 {
		r.statusCode = code
	}
}
func (r *mcpResponseRecorder) Write(data []byte) (int, error) {
	if r.statusCode == 0 {
		r.statusCode = http.StatusOK
	}
	return r.body.Write(data)
}
