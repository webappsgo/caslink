package handler

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

type adminTokenResponse struct {
	ID         int64    `json:"id"`
	Name       string   `json:"name"`
	Prefix     string   `json:"prefix"`
	Masked     string   `json:"masked"`
	Scopes     []string `json:"scopes"`
	CreatedAt  string   `json:"created_at"`
	LastUsedAt *string  `json:"last_used_at"`
	ExpiresAt  *string  `json:"expires_at"`
	RevokedAt  *string  `json:"revoked_at"`
}

func (h *AdminHandler) APIAdminTokens(w http.ResponseWriter, r *http.Request) {
	ownerID, ok := adminTokenOwner(w, r)
	if !ok {
		return
	}
	tokens, err := h.tokenService.ListTokens(r.Context(), "admin", ownerID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	result := make([]adminTokenResponse, 0, len(tokens))
	for _, token := range tokens {
		result = append(result, adminTokenResponseFrom(token))
	}
	respondJSON(w, http.StatusOK, map[string]any{"tokens": result})
}

func (h *AdminHandler) APIRevokeAdminToken(w http.ResponseWriter, r *http.Request) {
	ownerID, ok := adminTokenOwner(w, r)
	if !ok {
		return
	}
	tokenID, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || tokenID < 1 {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	if err := h.tokenService.RevokeToken(r.Context(), tokenID, "admin", ownerID); err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	actorID := ownerID
	h.recordAudit(r, &actorID, "token.revoke", "token:"+strconv.FormatInt(tokenID, 10), "admin API token revoked")
	w.WriteHeader(http.StatusNoContent)
}

func (h *AdminHandler) APIRotateAdminToken(w http.ResponseWriter, r *http.Request) {
	ownerID, ok := adminTokenOwner(w, r)
	if !ok {
		return
	}
	tokenID, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || tokenID < 1 {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	plaintext, token, err := h.tokenService.RotateToken(r.Context(), tokenID, "admin", ownerID)
	if errors.Is(err, service.ErrTokenNotFound) {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	actorID := ownerID
	h.recordAudit(r, &actorID, "token.rotate", "token:"+strconv.FormatInt(token.ID, 10), "admin API token rotated")
	respondJSON(w, http.StatusOK, map[string]any{
		"token":    plaintext,
		"metadata": adminTokenResponseFrom(token),
	})
}

func adminTokenOwner(w http.ResponseWriter, r *http.Request) (int64, bool) {
	record, ok := getBearerFromRequest(r)
	if !ok || record == nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return 0, false
	}
	if record.OwnerType != "admin" || record.OwnerID < 1 {
		respondError(w, http.StatusForbidden, i18n.Tr(r, "errors.forbidden"))
		return 0, false
	}
	if !record.Operator {
		scope := strings.ToLower(strings.TrimSpace(record.Scope))
		if scope != "global" && scope != "read" && scope != "read-write" {
			respondError(w, http.StatusForbidden, i18n.Tr(r, "errors.forbidden"))
			return 0, false
		}
		if r.Method != http.MethodGet && scope != "global" {
			respondError(w, http.StatusForbidden, i18n.Tr(r, "errors.forbidden"))
			return 0, false
		}
	}
	return record.OwnerID, true
}

func adminTokenResponseFrom(token *service.TokenRecord) adminTokenResponse {
	response := adminTokenResponse{
		ID: token.ID, Name: token.Name, Prefix: token.TokenPrefix, Masked: token.Masked(),
		Scopes: []string{token.Scope}, CreatedAt: token.CreatedAt.UTC().Format(time.RFC3339),
	}
	if token.LastUsedAt != nil {
		value := token.LastUsedAt.UTC().Format(time.RFC3339)
		response.LastUsedAt = &value
	}
	if token.ExpiresAt != nil {
		value := token.ExpiresAt.UTC().Format(time.RFC3339)
		response.ExpiresAt = &value
	}
	return response
}
