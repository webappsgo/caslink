package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

func (h *AdminHandler) APIServerRoles(w http.ResponseWriter, r *http.Request) {
	if _, ok := adminTokenOwner(w, r); !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		roles, err := h.userRoleService.List(r.Context())
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
		respondJSON(w, http.StatusOK, map[string]any{"roles": roles})
	case http.MethodPost:
		var request struct {
			Name        string   `json:"name"`
			Permissions []string `json:"permissions"`
		}
		if !decodeRoleJSON(w, r, &request) {
			return
		}
		role, err := h.userRoleService.Create(r.Context(), request.Name, request.Permissions)
		if errors.Is(err, service.ErrRoleConflict) {
			respondError(w, http.StatusConflict, i18n.Tr(r, "errors.conflict"))
			return
		}
		if errors.Is(err, service.ErrRoleValidation) {
			respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "errors.bad_request"))
			return
		}
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
		respondJSON(w, http.StatusCreated, role)
	default:
		w.Header().Set("Allow", "GET, POST")
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "errors.method_not_allowed"))
	}
}

func (h *AdminHandler) APIServerRole(w http.ResponseWriter, r *http.Request) {
	if _, ok := adminTokenOwner(w, r); !ok {
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	switch r.Method {
	case http.MethodGet:
		role, err := h.userRoleService.Get(r.Context(), id)
		if errors.Is(err, service.ErrRoleNotFound) {
			respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
			return
		}
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
		respondJSON(w, http.StatusOK, role)
	case http.MethodPatch:
		var request struct {
			Name        *string   `json:"name"`
			Permissions *[]string `json:"permissions"`
		}
		if !decodeRoleJSON(w, r, &request) {
			return
		}
		role, err := h.userRoleService.Update(r.Context(), id, request.Name, request.Permissions)
		writeRoleMutationError(w, r, err, "update")
		if err != nil {
			return
		}
		respondJSON(w, http.StatusOK, role)
	case http.MethodDelete:
		var request struct {
			ReplacementRoleID string `json:"replacement_role_id"`
		}
		if !decodeRoleJSON(w, r, &request) {
			return
		}
		err := h.userRoleService.Delete(r.Context(), id, request.ReplacementRoleID)
		writeRoleMutationError(w, r, err, "delete")
		if err != nil {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, PATCH, DELETE")
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "errors.method_not_allowed"))
	}
}

func decodeRoleJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return false
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return false
	}
	return true
}

func writeRoleMutationError(w http.ResponseWriter, r *http.Request, err error, action string) {
	switch {
	case err == nil:
		return
	case errors.Is(err, service.ErrRoleNotFound), errors.Is(err, service.ErrRoleValidation):
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "errors.bad_request"))
	case errors.Is(err, service.ErrRoleBuiltin):
		respondError(w, http.StatusConflict, i18n.Tr(r, "errors.conflict"))
	case errors.Is(err, service.ErrRoleConflict):
		respondError(w, http.StatusConflict, i18n.Tr(r, "errors.conflict"))
	default:
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
	}
}
