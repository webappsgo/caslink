package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

type clusterAPIKeyRequest struct {
	Key     string `json:"key"`
	Confirm string `json:"confirm"`
	Reason  string `json:"reason"`
}

// APIClusterAPIKey replaces or removes the stored global cluster key.
func (h *AdminHandler) APIClusterAPIKey(w http.ResponseWriter, r *http.Request) {
	if h.clusterService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "admin_config.cluster_unavailable"))
		return
	}
	if r.Method != http.MethodPut && r.Method != http.MethodDelete {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "errors.method_not_allowed"))
		return
	}
	var input clusterAPIKeyRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	if r.Method == http.MethodDelete {
		if input.Confirm != "REMOVE CLUSTER API KEY" || utf8.RuneCountInString(strings.TrimSpace(input.Reason)) < 10 || utf8.RuneCountInString(strings.TrimSpace(input.Reason)) > 500 {
			respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "errors.invalid_format"))
			return
		}
		if err := h.clusterService.RemoveClusterAPIKey(r.Context()); err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
		h.recordAudit(r, apiActorID(r), "cluster.api_key_removed", "cluster API key", "reason="+strings.TrimSpace(input.Reason))
		jsonAdminOK(w, map[string]bool{"removed": true})
		return
	}
	if input.Confirm != "SET CLUSTER API KEY" || utf8.RuneCountInString(strings.TrimSpace(input.Reason)) < 10 || utf8.RuneCountInString(strings.TrimSpace(input.Reason)) > 500 {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "errors.invalid_format"))
		return
	}
	if err := h.clusterService.SetClusterAPIKey(r.Context(), input.Key); err != nil {
		if errors.Is(err, service.ErrInvalidClusterAPIKey) {
			respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "errors.invalid_format"))
			return
		}
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	h.recordAudit(r, apiActorID(r), "cluster.api_key_set", "cluster API key", "reason="+strings.TrimSpace(input.Reason))
	jsonAdminOK(w, map[string]bool{"stored": true})
}

// APIClusterIdentity exposes this process's automated-join identity only to
// callers holding the shared cluster API key.
func (h *AdminHandler) APIClusterIdentity(w http.ResponseWriter, r *http.Request) {
	if h.clusterService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "admin_config.cluster_unavailable"))
		return
	}
	const prefix = "Bearer "
	authorization := r.Header.Get("Authorization")
	key := strings.TrimPrefix(authorization, prefix)
	if !strings.HasPrefix(authorization, prefix) || (!h.clusterService.ValidateClusterAPIKey(r.Context(), key) && !h.clusterService.ValidateConfiguredClusterAPIKeyForIdentity(r.Context(), key)) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="caslink", error="invalid_token"`)
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.token_invalid"))
		return
	}
	apiBasePath := "/api/v1"
	if h.cfg != nil {
		apiBasePath = h.cfg.Server.APIBasePath()
	}
	identity, err := h.clusterService.AutomatedIdentity(r.Context(), apiBasePath, h.adminPath)
	if err != nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "admin_config.cluster_unavailable"))
		return
	}
	respondJSON(w, http.StatusOK, identity)
}
