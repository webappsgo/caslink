package handler

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/webappsgo/caslink/src/common/i18n"
)

func (h *AdminHandler) APIAdminRestart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "errors.method_not_allowed"))
		return
	}
	var request struct {
		Confirm string `json:"confirm"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		respondErrorCode(w, http.StatusBadRequest, "INVALID_REQUEST", i18n.Tr(r, "errors.bad_request"))
		return
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		respondErrorCode(w, http.StatusBadRequest, "INVALID_REQUEST", i18n.Tr(r, "errors.bad_request"))
		return
	}
	if request.Confirm != "RESTART" {
		respondErrorCode(w, http.StatusUnprocessableEntity, "INVALID_CONFIRMATION", i18n.Tr(r, "errors.bad_request"))
		return
	}
	if !h.restartSupported {
		respondErrorCode(w, http.StatusConflict, "NO_SUPERVISOR", i18n.Tr(r, "errors.conflict"))
		return
	}
	if h.restartServer == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "errors.maintenance_mode"))
		return
	}
	h.recordAudit(r, adminActorID(r), "server.restart_requested", "server", "")
	respondJSON(w, http.StatusAccepted, map[string]bool{"restarting": true})
	h.scheduleServerRestart()
}

func (h *AdminHandler) AdminRestartPageAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	if h.getAdminFromSession(r) == nil {
		http.Redirect(w, r, h.basePath(), http.StatusSeeOther)
		return
	}
	if r.FormValue("confirm") != "RESTART" {
		http.Redirect(w, r, h.basePath()+"/info?restart_error=confirmation", http.StatusSeeOther)
		return
	}
	if !h.restartSupported {
		http.Redirect(w, r, h.basePath()+"/info?restart_error=no_supervisor", http.StatusSeeOther)
		return
	}
	if h.restartServer == nil {
		http.Redirect(w, r, h.basePath()+"/info?restart_error=unavailable", http.StatusSeeOther)
		return
	}
	h.recordAudit(r, adminActorID(r), "server.restart_requested", "server", "")
	http.Redirect(w, r, h.basePath()+"/info?restart_requested=1", http.StatusSeeOther)
	h.scheduleServerRestart()
}
