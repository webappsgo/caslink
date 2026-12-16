package handler

import (
	"net/http"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

type userConsentPageData struct {
	tmpl.Data
	Preferences        bool
	PreferencesEnabled bool
	Analytics          bool
	AnalyticsEnabled   bool
	History            []service.UserConsent
}

// ConsentSettings renders the account consent history and handles its
// CSRF-protected, no-JavaScript preference form.
func (h *UserHandler) ConsentSettings(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.T(lang, "notifications.unauthorized"), http.StatusUnauthorized)
		return
	}
	if h.consentService == nil || h.auditService == nil {
		http.Error(w, i18n.T(lang, "notifications.center_unavailable"), http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodPost {
		r = r.WithContext(service.WithAuditSource(r.Context(), "web"))
		if err := r.ParseForm(); err != nil {
			http.Error(w, i18n.T(lang, "notifications.invalid_action"), http.StatusBadRequest)
			return
		}
		consents := map[string]bool{
			"preferences": h.cfg.Server.Privacy.Cookies.Preferences.Enabled && r.PostFormValue("preferences") == "on",
			"analytics":   h.cfg.Server.Privacy.Cookies.Analytics.Enabled && r.PostFormValue("analytics") == "on",
		}
		if !h.appendUserConsents(w, r, user.ID, consents, "account_update", time.Time{}) {
			return
		}
		http.Redirect(w, r, "/users/consents?saved=1", http.StatusSeeOther)
		return
	}
	history, err := h.consentService.List(r.Context(), user.ID)
	if err != nil {
		http.Error(w, i18n.T(lang, "notifications.center_unavailable"), http.StatusInternalServerError)
		return
	}
	data := userConsentPageData{
		Data:               h.userPageData(r, i18n.T(lang, "preferences.cookie_categories"), user),
		PreferencesEnabled: h.cfg.Server.Privacy.Cookies.Preferences.Enabled,
		AnalyticsEnabled:   h.cfg.Server.Privacy.Cookies.Analytics.Enabled,
		History:            history,
	}
	if r.URL.Query().Get("saved") == "1" {
		data.Flash = &tmpl.Flash{Type: "success", Message: i18n.T(lang, "preferences.saved")}
	}
	for _, entry := range history {
		switch entry.Category {
		case "preferences":
			data.Preferences = entry.Value
		case "analytics":
			data.Analytics = entry.Value
		}
	}
	h.renderer.Render(w, "template/user/consents.tmpl", data)
}
