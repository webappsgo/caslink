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
	{key: "security_alert", labelKey: "event_security_alert"},
	{key: "scheduler_error", labelKey: "event_scheduler_error"},
	{key: "token_regenerated", labelKey: "event_token_regenerated"},
	{key: "update_available", labelKey: "event_update_available"},
	{key: "update_installed", labelKey: "event_update_installed"},
	{key: "update_failed", labelKey: "event_update_failed"},
	{key: "update_staged", labelKey: "event_update_staged"},
	{key: "welcome", labelKey: "event_welcome"},
	{key: "maintenance_entered", labelKey: "event_maintenance_entered"},
	{key: "maintenance_recovered", labelKey: "event_maintenance_recovered"},
}

type adminNotificationSettings struct {
	EmailEvents      map[string]bool `json:"email_events"`
	DiskLowThreshold int             `json:"disk_low_threshold"`
}

// APIAdminNotifications exposes the server-wide notification policy to
// authenticated administrators using the machine-readable settings contract.
func (h *AdminHandler) APIAdminNotifications(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		jsonAdminOK(w, adminNotificationSettings{
			EmailEvents:      cloneNotificationEmailEvents(h.cfg.Server.Notifications.Email.Events),
			DiskLowThreshold: h.cfg.Notify.DiskLow.Threshold,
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
		for _, event := range notificationEmailEvents {
			if err := h.store.SetConfigValue("notify.email.events."+event.key, strconv.FormatBool(body.EmailEvents[event.key]), "api"); err != nil {
				jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to save notification settings")
				return
			}
		}
		if err := h.store.SetConfigValue("notify.disk_low.threshold", strconv.Itoa(body.DiskLowThreshold), "api"); err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to save notification settings")
			return
		}
		if err := config.SetDropInValues(h.configDir, "notifications.yml", map[string]any{
			"notify.email.events":       body.EmailEvents,
			"notify.disk_low.threshold": body.DiskLowThreshold,
		}); err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to save notification settings")
			return
		}
		h.cfg.Server.Notifications.Email.Events = cloneNotificationEmailEvents(body.EmailEvents)
		h.cfg.Notify.DiskLow.Threshold = body.DiskLowThreshold
		h.cfg.Notify.DiskLow.Enabled = body.DiskLowThreshold > 0
		h.cfg.Notify.DiskLow.ThresholdPercent = body.DiskLowThreshold
		if h.scheduler != nil {
			h.scheduler.SetDiskLowConfig(h.cfg.Notify.DiskLow)
		}
		h.recordAudit(r, adminActorID(r), "notification_settings_updated", "notify", fmt.Sprintf("email_events=%d; disk_low_threshold=%d", len(body.EmailEvents), body.DiskLowThreshold))
		jsonAdminOK(w, map[string]bool{"saved": true})
	default:
		adminWebMethodNotAllowed(w)
	}
}

func validAdminNotificationSettings(settings adminNotificationSettings) bool {
	if settings.DiskLowThreshold < 0 || settings.DiskLowThreshold > 100 || len(settings.EmailEvents) != len(notificationEmailEvents) {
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

func (h *AdminHandler) persistAdminNotificationSettings(events map[string]bool, threshold int, actor string) error {
	for _, event := range notificationEmailEvents {
		if err := h.store.SetConfigValue("notify.email.events."+event.key, strconv.FormatBool(events[event.key]), actor); err != nil {
			return err
		}
	}
	if err := h.store.SetConfigValue("notify.disk_low.threshold", strconv.Itoa(threshold), actor); err != nil {
		return err
	}
	return config.SetDropInValues(h.configDir, "notifications.yml", map[string]any{
		"notify.email.events":       events,
		"notify.disk_low.threshold": threshold,
	})
}

// ConfigNotifications edits notification retention and server-wide email defaults.
func (h *AdminHandler) ConfigNotifications(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		h.saveCanonicalNotifications(w, r)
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
	h.renderCanonicalNotifications(w, r, flash, "")
}

func (h *AdminHandler) saveCanonicalNotifications(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.renderCanonicalNotifications(w, r, "", i18n.T(i18n.LangFromContext(r.Context()), "admin.notifications.settings_invalid"))
		return
	}
	threshold, err := strconv.Atoi(r.PostFormValue("disk_low_threshold"))
	if err != nil || threshold < 0 || threshold > 100 {
		h.renderCanonicalNotifications(w, r, "", i18n.T(i18n.LangFromContext(r.Context()), "admin.notifications.settings_invalid"))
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
	if err := h.persistAdminNotificationSettings(events, threshold, admin.Username); err != nil {
		h.renderCanonicalNotifications(w, r, "", i18n.T(i18n.LangFromContext(r.Context()), "admin.notifications.settings_failed"))
		return
	}
	h.cfg.Server.Notifications.Email.Events = events
	h.cfg.Notify.DiskLow.Threshold = threshold
	h.cfg.Notify.DiskLow.Enabled = threshold > 0
	h.cfg.Notify.DiskLow.ThresholdPercent = threshold
	if h.scheduler != nil {
		h.scheduler.SetDiskLowConfig(h.cfg.Notify.DiskLow)
	}
	h.recordAudit(r, &admin.ID, "notification_settings_updated", "notify", fmt.Sprintf("email_events=%d; disk_low_threshold=%d", len(events), threshold))
	http.Redirect(w, r, h.basePath()+"/notifications?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) renderCanonicalNotifications(w http.ResponseWriter, r *http.Request, flash, errMsg string) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusSeeOther)
		return
	}
	lang := i18n.LangFromContext(r.Context())
	var rows strings.Builder
	for _, event := range notificationEmailEvents {
		checked := ""
		if h.cfg.Server.Notifications.Email.Events[event.key] {
			checked = " checked"
		}
		label := i18n.T(lang, "admin.notifications."+event.labelKey)
		if label == "admin.notifications."+event.labelKey {
			label = strings.ReplaceAll(event.key, "_", " ")
		}
		fmt.Fprintf(&rows, `<tr><th scope="row"><label for="email-event-%s">%s</label></th><td><input id="email-event-%s" type="checkbox" name="email_event_%s"%s></td></tr>`,
			template.HTMLEscapeString(event.key), template.HTMLEscapeString(label), template.HTMLEscapeString(event.key), template.HTMLEscapeString(event.key), checked)
	}
	threshold := h.cfg.Notify.DiskLow.Threshold
	if threshold == 0 && h.cfg.Notify.DiskLow.Enabled {
		threshold = h.cfg.Notify.DiskLow.ThresholdPercent
	}
	feedback := ""
	if flash != "" {
		feedback += `<p class="alert alert-success" role="status">` + template.HTMLEscapeString(flash) + `</p>`
	}
	if errMsg != "" {
		feedback += `<p class="alert alert-error" role="alert">` + template.HTMLEscapeString(errMsg) + `</p>`
	}
	content := fmt.Sprintf(`<header class="page-header"><h1>%s</h1></header>%s<section class="section-card" aria-labelledby="notification-email-events"><h2 id="notification-email-events">%s</h2><form method="post" action="%s/notifications"><input type="hidden" name="csrf_token" value="%s"><table class="table"><thead><tr><th scope="col">%s</th><th scope="col">%s</th></tr></thead><tbody>%s</tbody></table><label for="disk-low-threshold">%s</label><input class="input" id="disk-low-threshold" name="disk_low_threshold" type="number" min="0" max="100" value="%d" required><p class="help-text">%s</p><button class="btn btn-primary" type="submit">%s</button></form></section>`,
		template.HTMLEscapeString(i18n.T(lang, "admin.notifications.settings_title")), feedback,
		template.HTMLEscapeString(i18n.T(lang, "admin.notifications.email_events_title")),
		template.HTMLEscapeString(h.basePath()), template.HTMLEscapeString(csrfTokenFromRequest(r)),
		template.HTMLEscapeString(i18n.T(lang, "notifications.event")), template.HTMLEscapeString(i18n.T(lang, "common.enabled")),
		rows.String(), template.HTMLEscapeString(i18n.T(lang, "admin.notifications.disk_low_threshold")), threshold,
		template.HTMLEscapeString(i18n.T(lang, "admin.notifications.email_events_help")), template.HTMLEscapeString(i18n.T(lang, "admin.notifications.save_settings")))
	h.adminLayout(w, r, i18n.T(lang, "admin.notifications.settings_title"), "/notifications", template.HTML(content), "", "")
}
