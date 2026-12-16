package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

func TestAdminTokenAPIUnauthorizedErrorIsLocalized(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/tokens?lang=fr", nil)
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.APIAdminTokens)).ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || !strings.Contains(response.Body.String(), i18n.T("fr", "errors.unauthorized")) {
		t.Fatalf("unauthorized token API status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAPIAdminTokensListsOnlyAuthenticatedAdminsTokens(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	sessionRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	sessionRequest.AddCookie(cookie)
	admin := h.getAdminFromSession(sessionRequest)
	if admin == nil {
		t.Fatal("admin session was not available")
	}
	if _, err := h.tokenService.CreateToken(t.Context(), admin.ID, "admin", "own-token", []string{"read"}, nil); err != nil {
		t.Fatalf("create owned token: %v", err)
	}
	if _, err := h.tokenService.CreateToken(t.Context(), admin.ID+999, "admin", "other-token", []string{"global"}, nil); err != nil {
		t.Fatalf("create other admin token: %v", err)
	}

	request := withAdminTokenOwner(httptest.NewRequest(http.MethodGet, "/security/tokens", nil), admin.ID)
	response := httptest.NewRecorder()
	h.APIAdminTokens(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	var body struct {
		OK   bool `json:"ok"`
		Data struct {
			Tokens []adminTokenResponse `json:"tokens"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	if !body.OK || len(body.Data.Tokens) != 1 || body.Data.Tokens[0].Name != "own-token" || len(body.Data.Tokens[0].Scopes) != 1 || body.Data.Tokens[0].Scopes[0] != "read" {
		t.Fatalf("unexpected owner-scoped response: %+v", body)
	}
	if strings.Contains(response.Body.String(), "other-token") || strings.Contains(response.Body.String(), "token_hash") {
		t.Fatal("response exposed another admin's token or a token hash")
	}
}

func TestAPIRotateAdminTokenPreservesPolicyAndRevealsReplacementOnce(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	sessionRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	sessionRequest.AddCookie(cookie)
	admin := h.getAdminFromSession(sessionRequest)
	if admin == nil {
		t.Fatal("admin session was not available")
	}
	expiresAt := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
	oldPlaintext, err := h.tokenService.CreateToken(t.Context(), admin.ID, "admin", "rotation-target", []string{"read-write"}, &expiresAt)
	if err != nil {
		t.Fatalf("create token to rotate: %v", err)
	}
	oldRecord, err := h.tokenService.ValidateToken(t.Context(), oldPlaintext)
	if err != nil {
		t.Fatalf("validate original token: %v", err)
	}

	request := httptest.NewRequest(http.MethodPost, "/security/tokens/"+strconv.FormatInt(oldRecord.ID, 10)+"/rotate", nil)
	request = withAdminTokenOwner(request, admin.ID)
	chiCtx := chi.NewRouteContext()
	chiCtx.URLParams.Add("id", strconv.FormatInt(oldRecord.ID, 10))
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, chiCtx))
	response := httptest.NewRecorder()
	h.APIRotateAdminToken(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	var body struct {
		OK   bool `json:"ok"`
		Data struct {
			Token    string             `json:"token"`
			Metadata adminTokenResponse `json:"metadata"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode rotation response: %v", err)
	}
	if !body.OK || body.Data.Token == "" || strings.Count(response.Body.String(), body.Data.Token) != 1 {
		t.Fatalf("replacement token was not returned exactly once: %s", response.Body.String())
	}
	if body.Data.Metadata.ID != oldRecord.ID || body.Data.Metadata.Name != oldRecord.Name || len(body.Data.Metadata.Scopes) != 1 || body.Data.Metadata.Scopes[0] != oldRecord.Scope || body.Data.Metadata.ExpiresAt == nil {
		t.Fatalf("rotation changed token identity or policy: %+v", body.Data.Metadata)
	}
	if _, err := h.tokenService.ValidateToken(t.Context(), oldPlaintext); !errors.Is(err, service.ErrTokenRevoked) {
		t.Fatalf("old token validation error = %v, want revoked", err)
	}
	newRecord, err := h.tokenService.ValidateToken(t.Context(), body.Data.Token)
	if err != nil {
		t.Fatalf("replacement token does not validate: %v", err)
	}
	if newRecord.ID != oldRecord.ID || newRecord.Name != oldRecord.Name || newRecord.Scope != oldRecord.Scope || newRecord.ExpiresAt == nil || !newRecord.ExpiresAt.Equal(expiresAt) {
		t.Fatalf("replacement token did not preserve metadata: %+v", newRecord)
	}
}

func TestAPIRevokeAdminTokenCannotRevokeAnotherAdminsToken(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	sessionRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	sessionRequest.AddCookie(cookie)
	admin := h.getAdminFromSession(sessionRequest)
	if admin == nil {
		t.Fatal("admin session was not available")
	}
	_, err := h.tokenService.CreateToken(t.Context(), admin.ID+999, "admin", "foreign", nil, nil)
	if err != nil {
		t.Fatalf("create other admin token: %v", err)
	}
	tokens, err := h.tokenService.ListTokens(t.Context(), "admin", admin.ID+999)
	if err != nil || len(tokens) != 1 {
		t.Fatalf("load other admin token: count=%d err=%v", len(tokens), err)
	}
	request := httptest.NewRequest(http.MethodDelete, "/security/tokens/"+strconv.FormatInt(tokens[0].ID, 10), nil)
	request = withAdminTokenOwner(request, admin.ID)
	chiCtx := chi.NewRouteContext()
	chiCtx.URLParams.Add("id", strconv.FormatInt(tokens[0].ID, 10))
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, chiCtx))
	response := httptest.NewRecorder()
	h.APIRevokeAdminToken(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404: %s", response.Code, response.Body.String())
	}
	remaining, err := h.tokenService.ListTokens(t.Context(), "admin", admin.ID+999)
	if err != nil || len(remaining) != 1 {
		t.Fatalf("another admin's token was changed: count=%d err=%v", len(remaining), err)
	}
}

func withAdminTokenOwner(request *http.Request, ownerID int64) *http.Request {
	record := &service.TokenRecord{OwnerType: "admin", OwnerID: ownerID, Scope: "global"}
	return request.WithContext(context.WithValue(request.Context(), BearerContextKey, record))
}
