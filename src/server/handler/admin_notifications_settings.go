package handler

import (
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
)

var notificationEmailEvents = []struct {
	key      string
	labelKey string
}{
	{key: "startup", labelKey: "event_startup"},
	{key: "shutdown", labelKey: "event_shutdown"},
	{key: "backup_complete", labelKey: "event_backup_complete"},
	{key: "backup_failed", labelKey: "event_backup_failed"},
	{key: "ssl_expiring", labelKey: "event_ssl_expiring"},
	{key: "ssl_renewed", labelKey: "event_ssl_renewed"},
	{key: "ssl_renewal_failed", labelKey: "event_ssl_renewal_failed"},
	{key: "login_alert", labelKey: "event_login_alert"},
	{key: "security_alert", labelKey: "event_security_alert"},
	{key: "scheduler_error", labelKey: "event_scheduler_error"},
	{key: "password_changed", labelKey: "event_password_changed"},
	{key: "token_regenerated", labelKey: "event_token_regenerated"},
	{key: "update_available", labelKey: "event_update_available"},
	{key: "update_installed", labelKey: "event_update_installed"},
	{key: "update_failed", labelKey: "event_update_failed"},
	{key: "update_staged", labelKey: "event_update_staged"},
}

type adminNotificationSettings struct {
	RetentionDays int             `json:"retention_days"`
	EmailEvents   map[string]bool `json:"email_events"`
}

// APIAdminNotifications exposes the server-wide notification policy to
// authenticated administrators using the machine-readable settings contract.
func (h *AdminHandler) APIAdminNotifications(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		jsonAdminOK(w, adminNotificationSettings{
			RetentionDays: h.cfg.Server.Notifications.RetentionDays,
			EmailEvents:   cloneNotificationEmailEvents(h.cfg.Server.Notifications.Email.Events),
		})
	case http.MethodPatch:
		var body adminNotificationSettings
		if !decodeWebAPIJSON(w, r, &body) {
			return
		}
		if !validAdminNotificationSettings(body) {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Invalid notification settings")
			return
		}
		if h.store == nil {
			jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to save notification settings")
			return
		}
		if err := h.persistAdminNotificationSettings(body); err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to save notification settings")
			return
		}
		h.cfg.Server.Notifications.RetentionDays = body.RetentionDays
		h.cfg.Server.Notifications.Email.Events = cloneNotificationEmailEvents(body.EmailEvents)
		if h.notificationService != nil {
			h.notificationService.SetRetentionDays(body.RetentionDays)
		}
		h.recordAudit(r, adminActorID(r), "notification_settings_updated", "server.notifications", fmt.Sprintf("retention_days=%d; email_events=%d", body.RetentionDays, len(body.EmailEvents)))
		jsonAdminOK(w, map[string]bool{"saved": true})
	default:
		adminWebMethodNotAllowed(w)
	}
}

func validAdminNotificationSettings(settings adminNotificationSettings) bool {
	if settings.RetentionDays < 1 || settings.RetentionDays > 3650 || len(settings.EmailEvents) != len(notificationEmailEvents) {
		return false
	}
	for _, event := range notificationEmailEvents {
		if _, ok := settings.EmailEvents[event.key]; !ok {
			return false
		}
	}
	return true
}

func cloneNotificationEmailEvents(events map[string]bool) map[string]bool {
	cloned := make(map[string]bool, len(events))
	for key, enabled := range events {
		cloned[key] = enabled
	}
	return cloned
}

func (h *AdminHandler) persistAdminNotificationSettings(settings adminNotificationSettings) error {
	for _, event := range notificationEmailEvents {
		if err := h.store.SetConfigValue("server.notifications.email.events."+event.key, strconv.FormatBool(settings.EmailEvents[event.key]), "api"); err != nil {
			return err
		}
	}
	if err := h.store.SetConfigValue("server.notifications.retention_days", strconv.Itoa(settings.RetentionDays), "api"); err != nil {
		return err
	}
	if err := config.SetDropInValue(h.configDir, "notifications.yml", []string{"server", "notifications", "retention_days"}, settings.RetentionDays); err != nil {
		return err
	}
	return config.SetDropInValue(h.configDir, "notifications.yml", []string{"server", "notifications", "email", "events"}, settings.EmailEvents)
}

// ConfigNotifications edits notification retention and server-wide email defaults.
func (h *AdminHandler) ConfigNotifications(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		h.saveConfigNotifications(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	flash := ""
	if r.URL.Query().Get("saved") == "1" {
		flash = i18n.T(i18n.LangFromContext(r.Context()), "admin.notifications.settings_saved")
	}
	h.renderConfigNotifications(w, r, h.cfg.Server.Notifications.RetentionDays, flash, "")
}

func (h *AdminHandler) saveConfigNotifications(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.renderConfigNotifications(w, r, h.cfg.Server.Notifications.RetentionDays, "", i18n.T(i18n.LangFromContext(r.Context()), "admin.notifications.settings_invalid"))
		return
	}
	days, err := strconv.Atoi(r.PostFormValue("retention_days"))
	if err != nil || days < 1 || days > 3650 {
		h.renderConfigNotifications(w, r, h.cfg.Server.Notifications.RetentionDays, "", i18n.T(i18n.LangFromContext(r.Context()), "admin.notifications.settings_invalid"))
		return
	}
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusSeeOther)
		return
	}
	events := make(map[string]bool, len(notificationEmailEvents))
	for _, event := range notificationEmailEvents {
		events[event.key] = r.PostFormValue("email_event_"+event.key) == "on"
	}
	if err := h.store.SetConfigValue("server.notifications.retention_days", strconv.Itoa(days), admin.Username); err != nil {
		h.renderConfigNotifications(w, r, h.cfg.Server.Notifications.RetentionDays, "", i18n.T(i18n.LangFromContext(r.Context()), "admin.notifications.settings_failed"))
		return
	}
	for _, event := range notificationEmailEvents {
		if err := h.store.SetConfigValue("server.notifications.email.events."+event.key, strconv.FormatBool(events[event.key]), admin.Username); err != nil {
			h.renderConfigNotifications(w, r, h.cfg.Server.Notifications.RetentionDays, "", i18n.T(i18n.LangFromContext(r.Context()), "admin.notifications.settings_failed"))
			return
		}
	}
	if err := config.SetDropInValue(h.configDir, "notifications.yml", []string{"server", "notifications", "retention_days"}, days); err != nil {
		h.renderConfigNotifications(w, r, h.cfg.Server.Notifications.RetentionDays, "", i18n.T(i18n.LangFromContext(r.Context()), "admin.notifications.settings_failed"))
		return
	}
	if err := config.SetDropInValue(h.configDir, "notifications.yml", []string{"server", "notifications", "email", "events"}, events); err != nil {
		h.renderConfigNotifications(w, r, h.cfg.Server.Notifications.RetentionDays, "", i18n.T(i18n.LangFromContext(r.Context()), "admin.notifications.settings_failed"))
		return
	}
	h.cfg.Server.Notifications.RetentionDays = days
	h.cfg.Server.Notifications.Email.Events = events
	if h.notificationService != nil {
		h.notificationService.SetRetentionDays(days)
	}
	h.recordAudit(r, &admin.ID, "notification_settings_updated", "server.notifications", fmt.Sprintf("retention_days=%d; email_events=%d", days, len(events)))
	http.Redirect(w, r, h.basePath()+"/notifications?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) renderConfigNotifications(w http.ResponseWriter, r *http.Request, days int, flash, errMsg string) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusSeeOther)
		return
	}
	lang := i18n.LangFromContext(r.Context())
	eventRows := strings.Builder{}
	for _, event := range notificationEmailEvents {
		checked := ""
		if h.cfg.Server.Notifications.Email.Events[event.key] {
			checked = " checked"
		}
		fmt.Fprintf(&eventRows, `<tr><th scope="row"><label for="email-event-%s">%s</label></th><td><input id="email-event-%s" type="checkbox" name="email_event_%s"%s></td></tr>`,
			template.HTMLEscapeString(event.key), template.HTMLEscapeString(i18n.T(lang, "admin.notifications."+event.labelKey)),
			template.HTMLEscapeString(event.key), template.HTMLEscapeString(event.key), checked)
	}
	content := fmt.Sprintf(`<h1 class="page-title">%s</h1>
<form method="POST" action="%s/notifications">
<input type="hidden" name="csrf_token" value="%s">
<section class="section-card">
  <div class="form-group">
    <label for="notification-retention-days">%s</label>
    <input class="input" id="notification-retention-days" name="retention_days" type="number" min="1" max="3650" required value="%d" aria-describedby="notification-retention-help">
    <div id="notification-retention-help" class="help-text">%s</div>
  </div>
</section>
<section class="section-card" aria-labelledby="notification-email-events-title">
  <h2 id="notification-email-events-title">%s</h2>
  <p>%s</p>
  <div class="table-wrapper"><table class="data-table"><thead><tr><th scope="col">%s</th><th scope="col">%s</th></tr></thead><tbody>%s</tbody></table></div>
</section>
<div class="form-actions"><button class="btn btn-primary" type="submit">%s</button></div>
</form>`,
		template.HTMLEscapeString(i18n.T(lang, "admin.notifications.settings_title")),
		template.HTMLEscapeString(h.basePath()),
		template.HTMLEscapeString(csrfTokenFromRequest(r)),
		template.HTMLEscapeString(i18n.T(lang, "admin.notifications.retention_days")),
		days,
		template.HTMLEscapeString(i18n.T(lang, "admin.notifications.retention_help")),
		template.HTMLEscapeString(i18n.T(lang, "admin.notifications.email_events_title")),
		template.HTMLEscapeString(i18n.T(lang, "admin.notifications.email_events_help")),
		template.HTMLEscapeString(i18n.T(lang, "notifications.event")),
		template.HTMLEscapeString(i18n.T(lang, "notifications.email")),
		eventRows.String(),
		template.HTMLEscapeString(i18n.T(lang, "admin.notifications.save_settings")),
	)
	h.adminLayout(w, r, i18n.T(lang, "admin.notifications.settings_title"), "/notifications", template.HTML(content), flash, errMsg)
}
