package handler

import (
	"database/sql"
	"net/http"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/store"
)

type adminSecurityThanksPageData struct {
	adminPageData
	Entries []store.SecurityThanksEntry
	SortBy  string
}

// AdminSecurityThanks displays and edits acknowledgments whose researchers
// opted into public credit.
func (h *AdminHandler) AdminSecurityThanks(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Error(w, i18n.Tr(r, "admin.security_thanks.unauthorized"), http.StatusUnauthorized)
		return
	}
	sortBy := r.URL.Query().Get("sort")
	if sortBy != "severity" {
		sortBy = "disclosed_on"
	}
	entries, err := h.store.ListAdminSecurityThanks(sortBy)
	if err != nil {
		http.Error(w, i18n.Tr(r, "admin.security_thanks.load_error"), http.StatusInternalServerError)
		return
	}
	data := adminSecurityThanksPageData{
		adminPageData: h.adminTemplateData(r, admin, i18n.Tr(r, "admin.security_thanks.title"), "security/thanks"),
		Entries:       entries,
		SortBy:        sortBy,
	}
	h.renderer.Render(w, "template/admin/security/thanks.tmpl", data)
}

// AdminSecurityThanksSave updates the visible credit fields without changing
// the researcher's original opt-in decision.
func (h *AdminHandler) AdminSecurityThanksSave(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Error(w, i18n.Tr(r, "admin.security_thanks.unauthorized"), http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "admin.security_thanks.invalid"), http.StatusBadRequest)
		return
	}
	for key := range r.PostForm {
		if key != "csrf_token" && key != "tracking_id" && key != "visible" && key != "credit" && key != "handle" {
			http.Error(w, i18n.Tr(r, "admin.security_thanks.invalid"), http.StatusBadRequest)
			return
		}
	}
	trackingID := strings.TrimSpace(r.PostFormValue("tracking_id"))
	credit := strings.TrimSpace(r.PostFormValue("credit"))
	handle := strings.TrimSpace(r.PostFormValue("handle"))
	visibleValues := r.PostForm["visible"]
	visible := false
	switch {
	case len(visibleValues) == 1 && visibleValues[0] == "false":
	case len(visibleValues) == 2 && visibleValues[0] == "false" && visibleValues[1] == "true":
		visible = true
	default:
		http.Error(w, i18n.Tr(r, "admin.security_thanks.invalid"), http.StatusBadRequest)
		return
	}
	if trackingID == "" || len(trackingID) > 128 || (visible && credit == "") || !validSecurityCredit(credit) || !validSecurityCredit(handle) {
		http.Error(w, i18n.Tr(r, "admin.security_thanks.invalid"), http.StatusUnprocessableEntity)
		return
	}
	if err := h.store.UpdateSecurityThanks(r.Context(), trackingID, credit, handle, visible); err != nil {
		if err == sql.ErrNoRows {
			http.NotFound(w, r)
			return
		}
		if err == store.ErrSecurityThanksOptIn {
			http.Error(w, i18n.Tr(r, "admin.security_thanks.invalid"), http.StatusUnprocessableEntity)
			return
		}
		http.Error(w, i18n.Tr(r, "admin.security_thanks.save_error"), http.StatusInternalServerError)
		return
	}
	h.recordAudit(r, &admin.ID, "security.thanks_updated", trackingID, "visible="+strconv.FormatBool(visible))
	sortBy := r.URL.Query().Get("sort")
	if sortBy != "severity" {
		sortBy = "disclosed_on"
	}
	http.Redirect(w, r, h.basePath()+"/security/thanks?sort="+sortBy, http.StatusSeeOther)
}

func validSecurityCredit(value string) bool {
	if utf8.RuneCountInString(value) > 100 {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}
