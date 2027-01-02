package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

// AdminStatusChangeResponse reports the result of an administrator lifecycle action.
type AdminStatusChangeResponse struct {
	Username              string `json:"username"`
	Status                string `json:"status"`
	Changed               bool   `json:"changed"`
	ActiveSessionsRevoked int    `json:"active_sessions_revoked"`
}

func (h *AdminHandler) APIDeleteAdmin(w http.ResponseWriter, r *http.Request) {
	actorID, ok := adminTokenOwner(w, r)
	if !ok {
		return
	}
	username := strings.TrimSpace(chi.URLParam(r, "username"))
	target, err := h.authService.GetAdminByUsername(r.Context(), username)
	if err != nil {
		writeAdminAccountError(w, r, err)
		return
	}
	sessionCount, err := h.adminSessionCount(r.Context(), target.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "admin.server_admin_api.sessions_load_failed"))
		return
	}
	actor := h.auditAdminUsername(r, &actorID)
	admin, err := h.authService.DeleteAdmin(r.Context(), username)
	if err != nil {
		writeAdminAccountError(w, r, err)
		return
	}
	h.recordAudit(r, &actorID, "admin.deleted", "admin:"+admin.Username, "deleted_admin_username="+admin.Username+";deleted_by="+actor)
	if sessionCount > 0 {
		h.recordAudit(r, &actorID, "admin.session_revoked", "admin:"+admin.Username, "admin_username="+admin.Username+";revoked_by="+actor+";session_count="+strconv.Itoa(sessionCount))
	}
	setClearSiteDataHeader(w, clearSiteDataAccountDeletion)
	respondJSON(w, http.StatusOK, map[string]any{"username": admin.Username, "deleted": true})
}

func (h *AdminHandler) APIDisableAdmin(w http.ResponseWriter, r *http.Request) {
	h.apiSetAdminDisabled(w, r, true)
}

func (h *AdminHandler) APIEnableAdmin(w http.ResponseWriter, r *http.Request) {
	h.apiSetAdminDisabled(w, r, false)
}

func (h *AdminHandler) apiSetAdminDisabled(w http.ResponseWriter, r *http.Request, disabled bool) {
	actorID, ok := adminTokenOwner(w, r)
	if !ok {
		return
	}
	username := strings.TrimSpace(chi.URLParam(r, "username"))
	var input struct {
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "admin.server_admin_api.reason_invalid"))
		return
	}
	input.Reason = strings.TrimSpace(input.Reason)
	if length := utf8.RuneCountInString(input.Reason); length < 10 || length > 500 {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "admin.server_admin_api.reason_invalid"))
		return
	}
	target, err := h.authService.GetAdminByUsername(r.Context(), username)
	if err != nil {
		writeAdminAccountError(w, r, err)
		return
	}
	if disabled && target.ID == actorID {
		respondError(w, http.StatusConflict, i18n.Tr(r, "admin.server_admin_api.self_disable"))
		return
	}
	admin, changed, revoked, err := h.authService.SetAdminDisabled(r.Context(), username, disabled)
	if err != nil {
		writeAdminAccountError(w, r, err)
		return
	}
	status := "enabled"
	if disabled {
		status = "disabled"
		setClearSiteDataHeader(w, clearSiteDataAccountDeletion)
		if changed && revoked > 0 {
			actor := h.auditAdminUsername(r, &actorID)
			details := "admin_username=" + admin.Username + ";revoked_by=" + actor + ";session_count=" + strconv.Itoa(revoked)
			h.recordAudit(r, &actorID, "admin.session_revoked", "admin:"+admin.Username, details)
		}
	}
	action := "admin.enabled"
	if disabled {
		action = "admin.disabled"
	}
	actor := h.auditAdminUsername(r, &actorID)
	h.recordAudit(r, &actorID, action, "admin:"+admin.Username, "admin_username="+admin.Username+";changed="+strconv.FormatBool(changed)+";reason="+input.Reason+";changed_by="+actor)
	respondJSON(w, http.StatusOK, AdminStatusChangeResponse{Username: admin.Username, Status: status, Changed: changed, ActiveSessionsRevoked: revoked})
}

func (h *AdminHandler) adminSessionCount(ctx context.Context, adminID int64) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var count int
	err := h.store.ServerDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_sessions WHERE admin_id=?`, adminID).Scan(&count)
	return count, err
}

func writeAdminAccountError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, service.ErrAdminNotFound):
		respondError(w, http.StatusNotFound, i18n.Tr(r, "admin.server_admin_api.not_found"))
	case errors.Is(err, service.ErrPrimaryAdminProtected):
		respondError(w, http.StatusConflict, i18n.Tr(r, "admin.server_admin_api.primary_protected"))
	case errors.Is(err, service.ErrLastEnabledAdmin):
		respondError(w, http.StatusConflict, i18n.Tr(r, "admin.server_admin_api.last_enabled_required"))
	default:
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "admin.server_admin_api.update_failed"))
	}
}
