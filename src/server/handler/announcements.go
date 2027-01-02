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

var announcementIDPattern = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)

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
	views := make([]announcementView, 0, len(h.cfg.Announcements.Messages))
	for _, item := range h.cfg.Announcements.Messages {
		views = append(views, announcementView{AnnouncementConfig: item, StartInput: announcementTimeInput(item.Start), EndInput: announcementTimeInput(item.End)})
	}
	h.renderer.Render(w, "template/admin/announcements.tmpl", struct {
		adminPageData
		Config   config.AnnouncementsConfig
		Messages []announcementView
		Message  string
	}{data, h.cfg.Announcements, views, message})
}

func (h *AdminHandler) renderAnnouncementError(w http.ResponseWriter, r *http.Request, status string, code int) {
	u := *r.URL
	query := u.Query()
	query.Set("status", status)
	u.RawQuery = query.Encode()
	request := r.Clone(r.Context())
	request.URL = &u
	w.WriteHeader(code)
	h.AdminAnnouncements(w, request)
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
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		h.renderAnnouncementError(w, r, "invalid", http.StatusBadRequest)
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
	updated := config.AnnouncementsConfig{Messages: []config.AnnouncementConfig{}}
	ids := r.Form["id"]
	for i, id := range ids {
		if strings.TrimSpace(id) == "" {
			h.renderAnnouncementError(w, r, "invalid", http.StatusUnprocessableEntity)
			return
		}
		if i >= 100 || i >= len(r.Form["type"]) || i >= len(r.Form["title"]) || i >= len(r.Form["message"]) || i >= len(r.Form["start"]) || i >= len(r.Form["end"]) || i >= len(r.Form["dismissible"]) {
			h.renderAnnouncementError(w, r, "invalid", http.StatusUnprocessableEntity)
			return
		}
		a := config.AnnouncementConfig{ID: strings.TrimSpace(id), Type: r.Form["type"][i], Title: strings.TrimSpace(r.Form["title"][i]), Message: strings.TrimSpace(r.Form["message"][i]), Start: normalizeAnnouncementTime(strings.TrimSpace(r.Form["start"][i])), End: normalizeAnnouncementTime(strings.TrimSpace(r.Form["end"][i])), Dismissible: r.Form["dismissible"][i] == "true"}
		if !announcementIDPattern.MatchString(a.ID) || a.Title == "" || a.Message == "" || len(a.Title) > 200 || len(a.Message) > 10000 || !validAnnouncementType(a.Type) || !validAnnouncementTime(a.Start) || !validAnnouncementTime(a.End) {
			h.renderAnnouncementError(w, r, "invalid", http.StatusUnprocessableEntity)
			return
		}
		start, _ := time.Parse(time.RFC3339, a.Start)
		end, _ := time.Parse(time.RFC3339, a.End)
		if !end.After(start) {
			h.renderAnnouncementError(w, r, "invalid", http.StatusUnprocessableEntity)
			return
		}
		for _, old := range updated.Messages {
			if old.ID == a.ID {
				h.renderAnnouncementError(w, r, "invalid", http.StatusUnprocessableEntity)
				return
			}
		}
		updated.Messages = append(updated.Messages, a)
	}
	if err := config.SetConfigValues(h.configDir, map[string]any{"announcements.messages": updated.Messages}); err != nil {
		h.renderAnnouncementError(w, r, "error", http.StatusInternalServerError)
		return
	}
	h.cfg.Announcements = updated
	h.recordAudit(r, nil, "config.updated", "announcements.messages", "")
	http.Redirect(w, r, h.basePath()+"/announcements?status=saved", http.StatusSeeOther)
}

func (h *AdminHandler) APIAdminAnnouncements(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		jsonAdminOK(w, map[string]any{"announcements": h.cfg.Announcements})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var body struct {
		Announcements *config.AnnouncementsConfig `json:"announcements"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil || decoder.Decode(new(any)) != io.EOF || body.Announcements == nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "announcements.invalid"))
		return
	}
	updated := *body.Announcements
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
	if err := config.SetConfigValues(h.configDir, map[string]any{"announcements.messages": updated.Messages}); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "CONFIG_WRITE_FAILED", i18n.Tr(r, "announcements.save_error"))
		return
	}
	h.cfg.Announcements = updated
	h.recordAudit(r, nil, "config.updated", "announcements.messages", "")
	jsonAdminOK(w, map[string]any{"announcements": updated})
}

// AdminAnnouncementAdd appends an editable draft notice without JavaScript.
func (h *AdminHandler) AdminAnnouncementAdd(w http.ResponseWriter, r *http.Request) {
	if h.getAdminFromSession(r) == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	if len(h.cfg.Announcements.Messages) >= 100 {
		h.renderAnnouncementError(w, r, "invalid", http.StatusUnprocessableEntity)
		return
	}
	updated := h.cfg.Announcements
	updated.Messages = append(append([]config.AnnouncementConfig(nil), updated.Messages...), config.AnnouncementConfig{ID: "notice-" + time.Now().UTC().Format("20060102150405"), Type: "info", Dismissible: true})
	if err := config.SetConfigValues(h.configDir, map[string]any{"announcements.messages": updated.Messages}); err != nil {
		h.renderAnnouncementError(w, r, "error", http.StatusInternalServerError)
		return
	}
	h.cfg.Announcements = updated
	h.recordAudit(r, nil, "config.updated", "announcements.messages", "")
	http.Redirect(w, r, h.basePath()+"/announcements", http.StatusSeeOther)
}

// AdminAnnouncementDelete removes the selected notice after validating its identifier.
func (h *AdminHandler) AdminAnnouncementDelete(w http.ResponseWriter, r *http.Request) {
	if h.getAdminFromSession(r) == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderAnnouncementError(w, r, "invalid", http.StatusBadRequest)
		return
	}
	id := r.FormValue("delete_id")
	updated := h.cfg.Announcements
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
		h.renderAnnouncementError(w, r, "invalid", http.StatusUnprocessableEntity)
		return
	}
	updated.Messages = filtered
	if err := config.SetConfigValues(h.configDir, map[string]any{"announcements.messages": updated.Messages}); err != nil {
		h.renderAnnouncementError(w, r, "error", http.StatusInternalServerError)
		return
	}
	h.cfg.Announcements = updated
	h.recordAudit(r, nil, "config.updated", "announcements.messages", "")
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
