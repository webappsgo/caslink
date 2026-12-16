package handler

import (
	"database/sql"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

func (h *AdminHandler) ConfigLockedAccounts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	accounts, err := h.authService.ListLockedAccounts(r.Context())
	if err != nil {
		h.respondAdminSelfError(w, r, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	for index := range accounts {
		if !accounts[index].Permanent && accounts[index].LockedUntil > 0 {
			accounts[index].LockedUntilDisplay = requestTimestamp(r, time.Unix(accounts[index].LockedUntil, 0))
		}
	}
	if h.isAdminAPIRequest(r) {
		respondJSON(w, http.StatusOK, accounts)
		return
	}
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	data := h.adminTemplateData(r, admin, i18n.T(i18n.LangFromContext(r.Context()), "admin.nav.security"), "/security/locked-accounts")
	if r.URL.Query().Get("unlocked") == "1" {
		data.Flash = i18n.Tr(r, "common.success")
	}
	h.renderer.Render(w, "template/admin/locked_accounts.tmpl", struct {
		adminPageData
		Accounts []service.LockedAccount
	}{data, accounts})
}

func (h *AdminHandler) UnlockLockedAccount(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete && r.Method != http.MethodPost {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	var adminID int64
	if admin := adminActorID(r); admin != nil {
		adminID = *admin
	} else if admin := h.getAdminFromSession(r); admin != nil {
		adminID = admin.ID
	}
	if adminID == 0 {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	kind := chi.URLParam(r, "kind")
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if (kind != "user" && kind != "admin") || err != nil || id <= 0 {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	if err := h.authService.UnlockAccountByID(r.Context(), kind, id, adminID, realClientIP(r), r.UserAgent()); err != nil {
		if err == sql.ErrNoRows {
			if r.Method == http.MethodDelete {
				respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
			} else {
				h.adminLayout(w, r, i18n.T(i18n.LangFromContext(r.Context()), "admin.nav.security"), "/security/locked-accounts", "", "", i18n.Tr(r, "errors.not_found"))
			}
		} else if r.Method == http.MethodDelete {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		} else {
			h.adminLayout(w, r, i18n.T(i18n.LangFromContext(r.Context()), "admin.nav.security"), "/security/locked-accounts", "", "", i18n.Tr(r, "errors.server_error"))
		}
		return
	}
	if r.Method == http.MethodDelete {
		respondJSON(w, http.StatusOK, map[string]any{"unlocked": true})
		return
	}
	http.Redirect(w, r, h.basePath()+"/security/locked-accounts?unlocked=1", http.StatusSeeOther)
}
