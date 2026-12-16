package handler

import (
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

func (h *AdminHandler) AdminServerAdminManage(w http.ResponseWriter, r *http.Request) {
	actor := h.getAdminFromSession(r)
	if actor == nil {
		http.Redirect(w, r, h.basePath(), http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	for key, values := range r.PostForm {
		if key != "username" && key != "action" && key != "reason" && key != "confirm" && key != "csrf_token" || len(values) != 1 {
			http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
			return
		}
	}
	username := strings.TrimSpace(r.PostForm.Get("username"))
	action := strings.TrimSpace(r.PostForm.Get("action"))
	if username == "" {
		http.Error(w, i18n.Tr(r, "errors.invalid_format"), http.StatusUnprocessableEntity)
		return
	}
	target, err := h.authService.GetAdminByUsername(r.Context(), username)
	if err != nil || target.ID == actor.ID {
		http.Error(w, i18n.Tr(r, "errors.not_found"), http.StatusNotFound)
		return
	}
	if action == "disable" || action == "enable" {
		reason := strings.TrimSpace(r.PostForm.Get("reason"))
		length := utf8.RuneCountInString(reason)
		if length < 10 || length > 500 {
			http.Error(w, i18n.Tr(r, "errors.invalid_format"), http.StatusUnprocessableEntity)
			return
		}
		updated, changed, revoked, err := h.authService.SetAdminDisabled(r.Context(), username, action == "disable")
		if err != nil {
			adminServerManageError(w, r, err)
			return
		}
		status, event := "enabled", "admin.enabled"
		if action == "disable" {
			status, event = "disabled", "admin.disabled"
		}
		h.recordAudit(r, &actor.ID, event, "admin:"+updated.Username, "admin_username="+updated.Username+";changed="+boolString(changed)+";reason="+reason+";changed_by="+actor.Username)
		if action == "disable" {
			setClearSiteDataHeader(w, h.cfg.Web.Headers, clearSiteDataSessionRevocation)
		}
		if revoked > 0 {
			h.recordAudit(r, &actor.ID, "admin.session_revoked", "admin:"+updated.Username, "admin_username="+updated.Username+";revoked_by="+actor.Username)
		}
		http.Redirect(w, r, h.basePath()+"/admins?saved="+status, http.StatusSeeOther)
		return
	}
	if action != "delete" || r.PostForm.Get("confirm") != username {
		http.Error(w, i18n.Tr(r, "errors.invalid_format"), http.StatusUnprocessableEntity)
		return
	}
	deleted, err := h.authService.DeleteAdmin(r.Context(), username)
	if err != nil {
		adminServerManageError(w, r, err)
		return
	}
	h.recordAudit(r, &actor.ID, "admin.deleted", "admin:"+deleted.Username, "deleted_admin_username="+deleted.Username+";deleted_by="+actor.Username)
	setClearSiteDataHeader(w, h.cfg.Web.Headers, clearSiteDataSessionRevocation)
	http.Redirect(w, r, h.basePath()+"/admins?saved=deleted", http.StatusSeeOther)
}

func adminServerManageError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, service.ErrAdminNotFound):
		http.Error(w, i18n.Tr(r, "errors.not_found"), http.StatusNotFound)
	case errors.Is(err, service.ErrPrimaryAdminProtected), errors.Is(err, service.ErrLastEnabledAdmin):
		http.Error(w, i18n.Tr(r, "errors.conflict"), http.StatusConflict)
	default:
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
	}
}

func boolString(value bool) string {
	if value {
		return "true"
	}
	return "false"
}
