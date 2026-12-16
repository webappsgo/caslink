package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

// APINotificationPreferences reads or updates the authenticated user's
// per-event notification preferences.
func (h *UserHandler) APINotificationPreferences(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	record, ok := getBearerFromRequest(r)
	if !ok || record == nil || record.OwnerID <= 0 || !strings.EqualFold(record.OwnerType, "user") {
		respondError(w, http.StatusUnauthorized, i18n.T(lang, "notifications.user_token_required"))
		return
	}
	if h.notificationService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.T(lang, "notifications.preferences_unavailable"))
		return
	}
	prefs, err := h.notificationService.UserPreferences(r.Context(), record.OwnerID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.T(lang, "notifications.load_preferences_failed"))
		return
	}
	switch r.Method {
	case http.MethodGet:
		respondJSON(w, http.StatusOK, prefs)
	case http.MethodPatch:
		var updates service.UserNotificationPreferences
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&updates) != nil {
			respondError(w, http.StatusBadRequest, i18n.T(lang, "notifications.invalid_preferences"))
			return
		}
		var trailing any
		if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
			respondError(w, http.StatusBadRequest, i18n.T(lang, "notifications.invalid_preferences"))
			return
		}
		if !validUserNotificationPreferenceKeys(updates.WebUI, prefs.WebUI) || !validUserNotificationPreferenceKeys(updates.Email, prefs.Email) {
			respondError(w, http.StatusUnprocessableEntity, i18n.T(lang, "notifications.invalid_preferences"))
			return
		}
		for key, value := range updates.WebUI {
			prefs.WebUI[key] = value
		}
		for key, value := range updates.Email {
			prefs.Email[key] = value
		}
		if err := h.notificationService.SaveUserPreferences(r.Context(), record.OwnerID, prefs); err != nil {
			respondError(w, http.StatusInternalServerError, i18n.T(lang, "notifications.save_preferences_failed"))
			return
		}
		respondJSON(w, http.StatusOK, prefs)
	default:
		w.Header().Set("Allow", "GET, PATCH")
		respondError(w, http.StatusMethodNotAllowed, i18n.T(lang, "notifications.method_not_allowed"))
	}
}

func validUserNotificationPreferenceKeys(updates, allowed map[string]bool) bool {
	for key := range updates {
		if _, ok := allowed[key]; !ok {
			return false
		}
	}
	return true
}
