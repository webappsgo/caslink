package handler

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
)

var announcementIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

// AdminAnnouncements renders and processes the server-rendered announcement editor.
func (h *AdminHandler) AdminAnnouncements(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	lang := i18n.LangFromContext(r.Context())
	data := h.adminTemplateData(r, admin, i18n.T(lang, "announcements.title"), "/announcements")
	data.CSRFToken = csrfTokenFromRequest(r)
	message := ""
	switch r.URL.Query().Get("status") {
	case "saved":
		message = i18n.T(lang, "announcements.saved")
	case "invalid":
		message = i18n.T(lang, "announcements.invalid")
	case "error":
		message = i18n.T(lang, "announcements.save_error")
	}
	views := make([]announcementView, 0, len(h.cfg.Web.Announcements.Messages))
	for _, item := range h.cfg.Web.Announcements.Messages {
		views = append(views, announcementView{AnnouncementConfig: item, StartInput: announcementTimeInput(item.Start), EndInput: announcementTimeInput(item.End)})
	}
	h.renderer.Render(w, "template/admin/announcements.tmpl", struct {
		adminPageData
		Config   config.AnnouncementsConfig
		Messages []announcementView
		Message  string
	}{data, h.cfg.Web.Announcements, views, message})
}

type announcementView struct {
	config.AnnouncementConfig
	StartInput string
	EndInput   string
}

func announcementTimeInput(value string) string {
	if value == "" {
		return ""
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return ""
	}
	return parsed.UTC().Format("2006-01-02T15:04")
}

// AdminAnnouncementsSave validates and atomically persists the announcement settings.
func (h *AdminHandler) AdminAnnouncementsSave(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, h.basePath()+"/announcements?status=invalid", http.StatusSeeOther)
		return
	}
	if r.FormValue("action") == "add" {
		h.AdminAnnouncementAdd(w, r)
		return
	}
	if action := r.FormValue("action"); strings.HasPrefix(action, "delete:") {
		r.Form.Set("delete_id", strings.TrimPrefix(action, "delete:"))
		h.AdminAnnouncementDelete(w, r)
		return
	}
	updated := config.AnnouncementsConfig{Enabled: r.FormValue("enabled") == "true", Messages: []config.AnnouncementConfig{}}
	ids := r.Form["id"]
	for i, id := range ids {
		if strings.TrimSpace(id) == "" {
			continue
		}
		if i >= 100 || i >= len(r.Form["type"]) || i >= len(r.Form["title"]) || i >= len(r.Form["message"]) || i >= len(r.Form["start"]) || i >= len(r.Form["end"]) || i >= len(r.Form["dismissible"]) {
			http.Redirect(w, r, h.basePath()+"/announcements?status=invalid", http.StatusSeeOther)
			return
		}
		a := config.AnnouncementConfig{ID: strings.TrimSpace(id), Type: r.Form["type"][i], Title: strings.TrimSpace(r.Form["title"][i]), Message: strings.TrimSpace(r.Form["message"][i]), Start: normalizeAnnouncementTime(strings.TrimSpace(r.Form["start"][i])), End: normalizeAnnouncementTime(strings.TrimSpace(r.Form["end"][i])), Dismissible: r.Form["dismissible"][i] == "true"}
		if !announcementIDPattern.MatchString(a.ID) || a.Title == "" || a.Message == "" || len(a.Title) > 200 || len(a.Message) > 10000 || !validAnnouncementType(a.Type) || !validAnnouncementTime(a.Start) || !validAnnouncementTime(a.End) {
			http.Redirect(w, r, h.basePath()+"/announcements?status=invalid", http.StatusSeeOther)
			return
		}
		start, _ := time.Parse(time.RFC3339, a.Start)
		end, _ := time.Parse(time.RFC3339, a.End)
		if !end.After(start) {
			http.Redirect(w, r, h.basePath()+"/announcements?status=invalid", http.StatusSeeOther)
			return
		}
		for _, old := range updated.Messages {
			if old.ID == a.ID {
				http.Redirect(w, r, h.basePath()+"/announcements?status=invalid", http.StatusSeeOther)
				return
			}
		}
		updated.Messages = append(updated.Messages, a)
	}
	if err := config.SetDropInValue(h.configDir, "announcements.yml", []string{"web", "announcements"}, updated); err != nil {
		http.Redirect(w, r, h.basePath()+"/announcements?status=error", http.StatusSeeOther)
		return
	}
	h.cfg.Web.Announcements = updated
	h.recordAudit(r, nil, "admin.announcements.updated", "web.announcements", "")
	http.Redirect(w, r, h.basePath()+"/announcements?status=saved", http.StatusSeeOther)
}

func (h *AdminHandler) APIAdminAnnouncements(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		jsonAdminOK(w, h.cfg.Web.Announcements)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var updated config.AnnouncementsConfig
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&updated); err != nil || decoder.Decode(new(any)) != io.EOF {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "announcements.invalid"))
		return
	}
	if len(updated.Messages) > 100 {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_ANNOUNCEMENT", i18n.Tr(r, "announcements.invalid"))
		return
	}
	seen := make(map[string]struct{}, len(updated.Messages))
	for _, item := range updated.Messages {
		if !announcementIDPattern.MatchString(item.ID) || item.Title == "" || len(item.Title) > 200 || item.Message == "" || len(item.Message) > 10000 || !validAnnouncementType(item.Type) || !validAnnouncementTime(item.Start) || !validAnnouncementTime(item.End) {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_ANNOUNCEMENT", i18n.Tr(r, "announcements.invalid"))
			return
		}
		start, _ := time.Parse(time.RFC3339, item.Start)
		end, _ := time.Parse(time.RFC3339, item.End)
		if !end.After(start) {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_ANNOUNCEMENT", i18n.Tr(r, "announcements.invalid"))
			return
		}
		if _, exists := seen[item.ID]; exists {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_ANNOUNCEMENT", i18n.Tr(r, "announcements.invalid"))
			return
		}
		seen[item.ID] = struct{}{}
	}
	if err := config.SetDropInValue(h.configDir, "announcements.yml", []string{"web", "announcements"}, updated); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "CONFIG_WRITE_FAILED", i18n.Tr(r, "announcements.save_error"))
		return
	}
	h.cfg.Web.Announcements = updated
	h.recordAudit(r, nil, "admin.announcements.updated", "web.announcements", "")
	jsonAdminOK(w, updated)
}

// AdminAnnouncementAdd appends an editable draft notice without JavaScript.
func (h *AdminHandler) AdminAnnouncementAdd(w http.ResponseWriter, r *http.Request) {
	if h.getAdminFromSession(r) == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	if len(h.cfg.Web.Announcements.Messages) >= 100 {
		http.Redirect(w, r, h.basePath()+"/announcements?status=invalid", http.StatusSeeOther)
		return
	}
	updated := h.cfg.Web.Announcements
	updated.Messages = append(append([]config.AnnouncementConfig(nil), updated.Messages...), config.AnnouncementConfig{ID: "notice-" + time.Now().UTC().Format("20060102150405"), Type: "info", Dismissible: true})
	if err := config.SetDropInValue(h.configDir, "announcements.yml", []string{"web", "announcements"}, updated); err != nil {
		http.Redirect(w, r, h.basePath()+"/announcements?status=error", http.StatusSeeOther)
		return
	}
	h.cfg.Web.Announcements = updated
	http.Redirect(w, r, h.basePath()+"/announcements", http.StatusSeeOther)
}

// AdminAnnouncementDelete removes the selected notice after validating its identifier.
func (h *AdminHandler) AdminAnnouncementDelete(w http.ResponseWriter, r *http.Request) {
	if h.getAdminFromSession(r) == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, h.basePath()+"/announcements?status=invalid", http.StatusSeeOther)
		return
	}
	id := r.FormValue("delete_id")
	updated := h.cfg.Web.Announcements
	filtered := make([]config.AnnouncementConfig, 0, len(updated.Messages))
	found := false
	for _, item := range updated.Messages {
		if item.ID == id {
			found = true
			continue
		}
		filtered = append(filtered, item)
	}
	if !found {
		http.Redirect(w, r, h.basePath()+"/announcements?status=invalid", http.StatusSeeOther)
		return
	}
	updated.Messages = filtered
	if err := config.SetDropInValue(h.configDir, "announcements.yml", []string{"web", "announcements"}, updated); err != nil {
		http.Redirect(w, r, h.basePath()+"/announcements?status=error", http.StatusSeeOther)
		return
	}
	h.cfg.Web.Announcements = updated
	http.Redirect(w, r, h.basePath()+"/announcements?status=saved", http.StatusSeeOther)
}

// DismissAnnouncement records a visitor's dismissal and returns to the referring page.
func (h *AdminHandler) DismissAnnouncement(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	id := r.FormValue("id")
	if !announcementIDPattern.MatchString(id) {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	ids := []string{}
	if c, err := r.Cookie("dismissed_announcements"); err == nil {
		value, _ := url.QueryUnescape(c.Value)
		for _, existing := range strings.Split(value, ",") {
			if announcementIDPattern.MatchString(existing) && existing != id {
				ids = append(ids, existing)
			}
		}
	}
	ids = append(ids, id)
	http.SetCookie(w, &http.Cookie{Name: "dismissed_announcements", Value: url.QueryEscape(strings.Join(ids, ",")), Path: "/", MaxAge: 31536000, SameSite: http.SameSiteLaxMode, Secure: config.RequestProto(r) == "https"})
	back := r.Referer()
	if parsed, err := url.Parse(back); err != nil || parsed.IsAbs() && parsed.Host != r.Host {
		back = "/"
	}
	if back == "" {
		back = "/"
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

func validAnnouncementType(value string) bool {
	return value == "info" || value == "warning" || value == "error" || value == "success"
}
func validAnnouncementTime(value string) bool {
	if value == "" {
		return true
	}
	_, err := time.Parse(time.RFC3339, value)
	return err == nil
}
func normalizeAnnouncementTime(value string) string {
	if value == "" {
		return ""
	}
	if parsed, err := time.Parse("2006-01-02T15:04", value); err == nil {
		return parsed.UTC().Format(time.RFC3339)
	}
	if parsed, err := time.Parse(time.RFC3339, value); err == nil {
		return parsed.UTC().Format(time.RFC3339)
	}
	return value
}
