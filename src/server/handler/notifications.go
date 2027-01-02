package handler

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	commonformat "github.com/webappsgo/caslink/src/common/format"
	"github.com/webappsgo/caslink/src/common/httputil"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

type userNotificationCenterPage struct {
	tmpl.Data
	Items       []service.Notification
	UnreadCount int64
}

type userNotificationPreferencesPage struct {
	tmpl.Data
	Preferences service.UserNotificationPreferences
	Events      []userNotificationPreferenceEvent
}

type userNotificationPreferenceEvent struct {
	Key      string
	Category string
	Label    string
	WebUI    bool
	Email    bool
	HasEmail bool
}

func (h *UserHandler) notifyUserPreferenceEvent(r *http.Request, userID int64, event string) {
	if h.notificationService == nil {
		return
	}
	text := i18n.T(i18n.LangFromContext(r.Context()), "notifications."+event)
	_, _ = h.notificationService.CreateUserEventNotification(r.Context(), userID, event, text, text, "")
}

func notifyNewUserLogin(r *http.Request, auth *service.AuthService, notifications *service.NotificationService, email *service.EmailService, locationLookup func(string) string, userID int64, ip, userAgent string) {
	user, err := auth.GetUserByID(r.Context(), userID)
	if err != nil {
		log.Printf("[notifications] unable to load account %d for login alert: %v", userID, err)
		return
	}
	text := i18n.T(i18n.LangFromContext(r.Context()), "notifications.login_new_location")
	if notifications != nil {
		if _, err := notifications.CreateUserNotification(r.Context(), userID, "security", text, text, "/users/security"); err != nil {
			log.Printf("[notifications] unable to store login alert for account %d: %v", userID, err)
		}
	}
	if email != nil {
		location := ""
		if locationLookup != nil {
			location = locationLookup(ip)
		}
		sendVerifiedUserAccountEmail(r, auth, userID, func(address string) error {
			return email.SendLoginAlert(address, user.Username, ip, location, userAgent, requestTimestamp(r, time.Now()))
		})
	}
}

func sendVerifiedUserAccountEmail(r *http.Request, auth *service.AuthService, userID int64, send func(string) error) {
	address, err := auth.UserAccountEmailRecipient(r.Context(), userID)
	if errors.Is(err, service.ErrUserAccountEmailUnverified) {
		return
	}
	if err != nil {
		log.Printf("[notifications] unable to resolve verified account email for user %d: %v", userID, err)
		return
	}
	if err := send(address); err != nil {
		log.Printf("[notifications] unable to send account email for user %d: %v", userID, err)
	}
}

func notifyOtherAdminsLogin(r *http.Request, notifications *service.NotificationService, adminID int64, link string) {
	if notifications == nil {
		return
	}
	text := i18n.T(i18n.LangFromContext(r.Context()), "notifications.admin_logged_in")
	if err := notifications.NotifyOtherAdminsLogin(r.Context(), adminID, text, text, link); err != nil {
		log.Printf("[notifications] unable to notify other administrators about login for account %d: %v", adminID, err)
	}
}

func (h *UserSecurityHandler) notifyRequiredUserEvent(r *http.Request, userID int64, event string) {
	if h.notificationService == nil {
		return
	}
	text := i18n.T(i18n.LangFromContext(r.Context()), "notifications."+event)
	_, _ = h.notificationService.CreateUserNotification(r.Context(), userID, "security", text, text, "")
}

func userNotificationPreferenceEvents(prefs service.UserNotificationPreferences, lang string) []userNotificationPreferenceEvent {
	return []userNotificationPreferenceEvent{
		{Key: "profile_updated", Category: i18n.T(lang, "notifications.account"), Label: i18n.T(lang, "notifications.profile_updated"), WebUI: prefs.WebUI["profile_updated"]},
		{Key: "api_token_created", Category: i18n.T(lang, "notifications.account"), Label: i18n.T(lang, "notifications.api_token_created"), WebUI: prefs.WebUI["api_token_created"]},
		{Key: "api_token_revoked", Category: i18n.T(lang, "notifications.account"), Label: i18n.T(lang, "notifications.api_token_revoked"), WebUI: prefs.WebUI["api_token_revoked"]},
	}
}

type adminNotificationCenterPage struct {
	adminPageData
	Items       []service.Notification
	UnreadCount int64
}

// Notifications renders the current user's persistent notification center and
// handles its no-JavaScript mark-read form posts.
func (h *UserHandler) Notifications(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.T(lang, "notifications.unauthorized"), http.StatusUnauthorized)
		return
	}
	if h.notificationService == nil {
		http.Error(w, i18n.T(lang, "notifications.center_unavailable"), http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			http.Error(w, i18n.T(lang, "notifications.invalid_action"), http.StatusBadRequest)
			return
		}
		var err error
		switch r.PostFormValue("action") {
		case "mark_read":
			err = h.notificationService.MarkUserRead(r.Context(), user.ID, r.PostFormValue("notification_id"))
		case "mark_all_read":
			_, err = h.notificationService.MarkAllUserRead(r.Context(), user.ID)
		case "clear_all":
			err = h.notificationService.ClearUserNotifications(r.Context(), user.ID)
		default:
			http.Error(w, i18n.T(lang, "notifications.invalid_action"), http.StatusBadRequest)
			return
		}
		if err != nil {
			writeNotificationError(w, r, err)
			return
		}
		baseURL := notificationBaseURL(h.cfg, r)
		redirectPath := "/users/notifications"
		if r.PostFormValue("action") == "mark_read" {
			redirectPath = safeNotificationRedirect(r.PostFormValue("redirect"), redirectPath)
		}
		http.Redirect(w, r, tmpl.TemplatePath(baseURL, redirectPath), http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, i18n.T(lang, "notifications.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	items, err := h.notificationService.ListUserNotifications(r.Context(), user.ID, service.NotificationMaxList)
	if err != nil {
		writeNotificationError(w, r, err)
		return
	}
	unread, err := h.notificationService.UserUnreadCount(r.Context(), user.ID)
	if err != nil {
		writeNotificationError(w, r, err)
		return
	}
	if httputil.AcceptsMediaType(r.Header.Get("Accept"), "application/json") {
		respondJSON(w, http.StatusOK, map[string]any{"items": items, "unread_count": unread})
		return
	}
	base := newPageData(h.cfg, r, i18n.T(i18n.LangFromContext(r.Context()), "notifications.title"), user)
	applyNotificationHeader(&base, notificationViewList(items, 5, i18n.LangFromContext(r.Context()), requestTimeLocation(r, user), user.DateFormat, user.TimeFormat), unread)
	data := userNotificationCenterPage{Data: base, Items: items, UnreadCount: unread}
	if h.renderer == nil {
		http.Error(w, i18n.T(lang, "notifications.renderer_unavailable"), http.StatusInternalServerError)
		return
	}
	h.renderer.Render(w, "template/user/notifications.tmpl", data)
}

func (h *UserHandler) MarkAllNotificationsRead(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "notifications.unauthorized"), http.StatusUnauthorized)
		return
	}
	if h.notificationService == nil {
		http.Error(w, i18n.Tr(r, "notifications.center_unavailable"), http.StatusServiceUnavailable)
		return
	}
	if _, err := h.notificationService.MarkAllUserRead(r.Context(), user.ID); err != nil {
		writeNotificationError(w, r, err)
		return
	}
	http.Redirect(w, r, tmpl.TemplatePath(notificationBaseURL(h.cfg, r), "/users/notifications"), http.StatusSeeOther)
}

func (h *UserHandler) MarkNotificationRead(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "notifications.unauthorized"), http.StatusUnauthorized)
		return
	}
	if h.notificationService == nil {
		http.Error(w, i18n.Tr(r, "notifications.center_unavailable"), http.StatusServiceUnavailable)
		return
	}
	if err := h.notificationService.MarkUserRead(r.Context(), user.ID, chi.URLParam(r, "notification_id")); err != nil {
		writeNotificationError(w, r, err)
		return
	}
	destination := safeNotificationRedirect(r.PostFormValue("redirect"), "/users/notifications")
	http.Redirect(w, r, tmpl.TemplatePath(notificationBaseURL(h.cfg, r), destination), http.StatusSeeOther)
}

// NotificationPreferences renders and updates the signed-in user's delivery preferences.
func (h *UserHandler) NotificationPreferences(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.T(lang, "notifications.unauthorized"), http.StatusUnauthorized)
		return
	}
	if h.notificationService == nil {
		http.Error(w, i18n.T(lang, "notifications.preferences_unavailable"), http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			http.Error(w, i18n.T(lang, "notifications.invalid_preferences"), http.StatusBadRequest)
			return
		}
		prefs := service.UserNotificationPreferences{WebUI: map[string]bool{}, Email: map[string]bool{}}
		for _, event := range []string{"profile_updated", "api_token_created", "api_token_revoked"} {
			prefs.WebUI[event] = r.PostFormValue("webui_"+event) == "on"
		}
		if err := h.notificationService.SaveUserPreferences(r.Context(), user.ID, prefs); err != nil {
			http.Error(w, i18n.T(lang, "notifications.save_preferences_failed"), http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, tmpl.TemplatePath(notificationBaseURL(h.cfg, r), "/users/settings/notifications?saved=1"), http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, i18n.T(lang, "notifications.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	prefs, err := h.notificationService.UserPreferences(r.Context(), user.ID)
	if err != nil {
		http.Error(w, i18n.T(lang, "notifications.load_preferences_failed"), http.StatusInternalServerError)
		return
	}
	data := userNotificationPreferencesPage{Data: newPageData(h.cfg, r, i18n.T(lang, "notifications.preferences_title"), user), Preferences: prefs, Events: userNotificationPreferenceEvents(prefs, lang)}
	if r.URL.Query().Get("saved") == "1" {
		data.Flash = &tmpl.Flash{Type: "success", Message: i18n.T(i18n.LangFromContext(r.Context()), "notifications.preferences_saved")}
	}
	h.renderer.Render(w, "template/user/notification_preferences.tmpl", data)
}

// APINotifications serves the current user's list and owner-scoped read
// operations. Identity is taken only from the authenticated bearer token.
func (h *UserHandler) APINotifications(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	record, ok := getBearerFromRequest(r)
	if !ok || record == nil || !strings.EqualFold(record.OwnerType, "user") || record.OwnerID <= 0 {
		respondError(w, http.StatusUnauthorized, i18n.T(lang, "notifications.user_token_required"))
		return
	}
	if h.notificationService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.T(lang, "notifications.center_unavailable"))
		return
	}
	switch r.Method {
	case http.MethodGet:
		items, err := h.notificationService.ListUserNotifications(r.Context(), record.OwnerID, service.NotificationMaxList)
		if err != nil {
			writeNotificationAPIError(w, r, err)
			return
		}
		unread, err := h.notificationService.UserUnreadCount(r.Context(), record.OwnerID)
		if err != nil {
			writeNotificationAPIError(w, r, err)
			return
		}
		respondJSON(w, http.StatusOK, map[string]any{"items": items, "unread_count": unread})
	case http.MethodPost:
		path := strings.TrimRight(r.URL.Path, "/")
		if strings.HasSuffix(path, "/read-all") {
			changed, err := h.notificationService.MarkAllUserRead(r.Context(), record.OwnerID)
			if err != nil {
				writeNotificationAPIError(w, r, err)
				return
			}
			respondJSON(w, http.StatusOK, map[string]int64{"updated": changed})
			return
		}
		if !strings.HasSuffix(path, "/read") {
			respondError(w, http.StatusMethodNotAllowed, i18n.T(lang, "notifications.method_not_allowed"))
			return
		}
		id := strings.TrimSpace(chi.URLParam(r, "notification_id"))
		if err := h.notificationService.MarkUserRead(r.Context(), record.OwnerID, id); err != nil {
			writeNotificationAPIError(w, r, err)
			return
		}
		respondJSON(w, http.StatusOK, map[string]any{"id": id, "read": true})
	case http.MethodDelete:
		if err := h.notificationService.ClearUserNotifications(r.Context(), record.OwnerID); err != nil {
			writeNotificationAPIError(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		respondError(w, http.StatusMethodNotAllowed, i18n.T(lang, "notifications.method_not_allowed"))
	}
}

// AdminSelfNotificationHistory is separate from the existing /notifications
// preference screen. The route stays inside the authenticated admin's self
// area, and selfAdmin enforces account identity for both sessions and tokens.
func (h *AdminHandler) AdminSelfNotificationHistory(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	admin, ok := h.selfAdmin(w, r)
	if !ok {
		return
	}
	if h.notificationService == nil {
		h.respondAdminSelfError(w, r, http.StatusServiceUnavailable, i18n.T(lang, "notifications.center_unavailable"))
		return
	}
	isAPI := h.isAdminAPIRequest(r)
	switch r.Method {
	case http.MethodGet:
		var items []service.Notification
		var err error
		if isAPI && strings.EqualFold(r.URL.Query().Get("unread"), "true") {
			items, err = h.notificationService.ListUnreadAdminNotifications(r.Context(), admin.ID, service.NotificationMaxList)
		} else {
			items, err = h.notificationService.ListAdminNotifications(r.Context(), admin.ID, service.NotificationMaxList)
		}
		if err != nil {
			if isAPI {
				writeNotificationAPIError(w, r, err)
			} else {
				h.respondAdminSelfError(w, r, http.StatusInternalServerError, i18n.T(lang, "notifications.load_notifications_failed"))
			}
			return
		}
		unread, err := h.notificationService.AdminUnreadCount(r.Context(), admin.ID)
		if err != nil {
			if isAPI {
				writeNotificationAPIError(w, r, err)
			} else {
				h.respondAdminSelfError(w, r, http.StatusInternalServerError, i18n.T(lang, "notifications.load_notifications_failed"))
			}
			return
		}
		if isAPI || httputil.AcceptsMediaType(r.Header.Get("Accept"), "application/json") {
			jsonAdminOK(w, map[string]any{"items": items, "unread_count": unread})
			return
		}
		if h.renderer == nil {
			http.Error(w, i18n.T(lang, "notifications.admin_renderer_unavailable"), http.StatusInternalServerError)
			return
		}
		data := h.adminTemplateData(r, admin, i18n.T(i18n.LangFromContext(r.Context()), "notifications.title"), "/notifications")
		page := adminNotificationCenterPage{adminPageData: data, Items: items, UnreadCount: unread}
		h.renderer.Render(w, "template/admin/notification_center.tmpl", page)
	case http.MethodPost:
		if !isAPI {
			if err := r.ParseForm(); err != nil {
				http.Error(w, i18n.T(lang, "notifications.invalid_action"), http.StatusBadRequest)
				return
			}
		}
		var changed int64
		var err error
		path := strings.TrimRight(r.URL.Path, "/")
		if strings.HasSuffix(path, "/read-all") {
			changed, err = h.notificationService.MarkAllAdminRead(r.Context(), admin.ID)
		} else if strings.HasSuffix(path, "/clear") {
			if isAPI || r.PostFormValue("action") != "clear_all" {
				http.Error(w, i18n.T(lang, "notifications.invalid_action"), http.StatusBadRequest)
				return
			}
			err = h.notificationService.ClearAdminNotifications(r.Context(), admin.ID)
		} else if strings.HasSuffix(path, "/read") {
			id := strings.TrimSpace(chi.URLParam(r, "notification_id"))
			err = h.notificationService.MarkAdminRead(r.Context(), admin.ID, id)
			if err == nil && isAPI {
				jsonAdminOK(w, map[string]any{"id": id, "read": true})
				return
			}
		} else if isAPI {
			jsonAdminErr(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", i18n.T(lang, "notifications.method_not_allowed"))
			return
		} else {
			switch r.PostFormValue("action") {
			case "mark_read":
				err = h.notificationService.MarkAdminRead(r.Context(), admin.ID, r.PostFormValue("notification_id"))
			case "mark_all_read":
				changed, err = h.notificationService.MarkAllAdminRead(r.Context(), admin.ID)
			default:
				http.Error(w, i18n.T(lang, "notifications.invalid_action"), http.StatusBadRequest)
				return
			}
		}
		if err != nil {
			if isAPI {
				writeNotificationAPIError(w, r, err)
			} else {
				writeNotificationError(w, r, err)
			}
			return
		}
		if isAPI {
			jsonAdminOK(w, map[string]int64{"updated": changed})
			return
		}
		redirectPath := h.basePath() + "/" + admin.Username + "/notifications"
		if strings.HasSuffix(path, "/read") || r.PostFormValue("action") == "mark_read" {
			redirectPath = safeNotificationRedirect(r.PostFormValue("redirect"), redirectPath)
		}
		http.Redirect(w, r, tmpl.TemplatePath(notificationBaseURL(h.cfg, r), redirectPath), http.StatusSeeOther)
	case http.MethodDelete:
		if !isAPI {
			http.Error(w, i18n.T(lang, "notifications.method_not_allowed"), http.StatusMethodNotAllowed)
			return
		}
		if err := h.notificationService.ClearAdminNotifications(r.Context(), admin.ID); err != nil {
			writeNotificationAPIError(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		http.Error(w, i18n.T(lang, "notifications.method_not_allowed"), http.StatusMethodNotAllowed)
	}
}

func writeNotificationError(w http.ResponseWriter, r *http.Request, err error) {
	lang := i18n.LangFromContext(r.Context())
	if err == service.ErrNotificationNotFound {
		http.Error(w, i18n.T(lang, "notifications.not_found"), http.StatusNotFound)
		return
	}
	if err == service.ErrNotificationInvalid || err == service.ErrNotificationPrincipal {
		http.Error(w, i18n.T(lang, "notifications.invalid_notification"), http.StatusBadRequest)
		return
	}
	http.Error(w, i18n.T(lang, "notifications.update_failed"), http.StatusInternalServerError)
}

func writeNotificationAPIError(w http.ResponseWriter, r *http.Request, err error) {
	lang := i18n.LangFromContext(r.Context())
	switch err {
	case service.ErrNotificationNotFound:
		respondError(w, http.StatusNotFound, i18n.T(lang, "notifications.not_found"))
	case service.ErrNotificationInvalid, service.ErrNotificationPrincipal:
		respondError(w, http.StatusBadRequest, i18n.T(lang, "notifications.invalid_notification"))
	default:
		respondError(w, http.StatusInternalServerError, i18n.T(lang, "notifications.update_failed"))
	}
}

func notificationBaseURL(cfg *config.ServerConfig, r *http.Request) string {
	if cfg == nil {
		return ""
	}
	return config.RequestBaseURL(r, cfg.Server.BaseURL)
}

func (h *UserHandler) userPageData(r *http.Request, title string, user *service.User) tmpl.Data {
	return notificationPageData(h.cfg, r, title, user, h.notificationService)
}

func notificationPageData(cfg *config.ServerConfig, r *http.Request, title string, user *service.User, notifications *service.NotificationService) tmpl.Data {
	data := newPageData(cfg, r, title, user)
	if user == nil || notifications == nil {
		return data
	}
	items, err := notifications.ListUserNotifications(r.Context(), user.ID, 5)
	if err != nil {
		log.Printf("notification header list failed for user %d: %v", user.ID, err)
		return data
	}
	unread, err := notifications.UserUnreadCount(r.Context(), user.ID)
	if err != nil {
		log.Printf("notification header count failed for user %d: %v", user.ID, err)
		return data
	}
	applyNotificationHeader(&data, notificationViewList(items, 5, i18n.LangFromContext(r.Context()), requestTimeLocation(r, user), user.DateFormat, user.TimeFormat), unread)
	return data
}

func applyNotificationHeader(data *tmpl.Data, items []tmpl.NotificationView, unread int64) {
	data.NotificationUnreadCount = int(unread)
	if unread > 9 {
		data.NotificationBadge = "9+"
	} else if unread > 0 {
		data.NotificationBadge = fmt.Sprintf("%d", unread)
	}
	data.NotificationItems = items
}

func notificationViewList(items []service.Notification, limit int, lang string, location *time.Location, dateFormat, timeFormat string) []tmpl.NotificationView {
	if limit > 0 && len(items) > limit {
		items = items[:limit]
	}
	views := make([]tmpl.NotificationView, 0, len(items))
	for _, item := range items {
		views = append(views, tmpl.NotificationView{
			ID:               item.ID,
			Type:             item.Type,
			Title:            item.Title,
			Message:          item.Message,
			Link:             item.Link,
			Read:             item.Read,
			CreatedAt:        item.CreatedAt.Format(time.RFC3339),
			DisplayCreatedAt: commonformat.FormatTimeWithPreferences(item.CreatedAt, lang, location, dateFormat, timeFormat),
		})
	}
	return views
}

func safeNotificationRedirect(path, fallback string) string {
	if path == "" || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.ContainsAny(path, "\\\r\n\x00") {
		return fallback
	}
	parsed, err := url.Parse(path)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || !strings.HasPrefix(parsed.Path, "/") || strings.HasPrefix(parsed.Path, "//") {
		return fallback
	}
	return path
}
