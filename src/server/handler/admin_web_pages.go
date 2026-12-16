package handler

import (
	"encoding/json"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
)

type adminWellKnownRow struct {
	Name       string
	Path       string
	PublicURL  string
	Navigable  bool
	Enabled    bool
	Status     string
	Source     string
	PreviewURL string
}

type adminWebPageData struct {
	adminPageData
	RootHealthz     bool
	Allow           string
	Deny            string
	Contact         string
	Expires         string
	Rows            []adminWellKnownRow
	Preview         string
	PreviewEntry    string
	PreviewSelected bool
}

func (h *AdminHandler) ConfigWeb(w http.ResponseWriter, r *http.Request) {
	settings := h.currentAdminWebSettings()
	data := adminWebPageData{RootHealthz: settings.Server.Healthz.Root.Enabled}
	h.renderWebPage(w, r, "/web", data, webSaved(r), "")
}

func (h *AdminHandler) ConfigWebAction(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.webPageError(w, r, "/web", "invalid_form")
		return
	}
	settings := h.currentAdminWebSettings()
	settings.Server.Healthz.Root.Enabled = r.FormValue("root_healthz") == "true"
	if err := h.saveAdminWebSettings(settings); err != nil {
		h.webPageError(w, r, "/web", "save_failed")
		return
	}
	h.recordAudit(r, nil, "admin.web.updated", "web", "")
	http.Redirect(w, r, h.basePath()+"/web?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) ConfigWebRobots(w http.ResponseWriter, r *http.Request) {
	settings, err := h.currentRobotsSettings()
	if err != nil {
		h.webPageError(w, r, "/web/robots", "load_failed")
		return
	}
	data := adminWebPageData{
		Allow:   strings.Join(settings.Allow, "\n"),
		Deny:    strings.Join(settings.Deny, "\n"),
		Preview: h.webPreview(r, "robots.txt"),
	}
	h.renderWebPage(w, r, "/web/robots", data, webSaved(r), "")
}

func (h *AdminHandler) ConfigWebRobotsSave(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.webPageError(w, r, "/web/robots", "invalid_form")
		return
	}
	settings := adminRobotsSettings{Allow: splitWebLines(r.FormValue("allow")), Deny: splitWebLines(r.FormValue("deny"))}
	if err := validateRobotsSettings(settings); err != nil {
		h.webPageError(w, r, "/web/robots", "invalid_robots")
		return
	}
	if err := h.setWebValue("web.robots.allow", settings.Allow); err != nil {
		h.webPageError(w, r, "/web/robots", "save_failed")
		return
	}
	if err := h.setWebValue("web.robots.deny", settings.Deny); err != nil {
		h.webPageError(w, r, "/web/robots", "save_failed")
		return
	}
	h.recordAudit(r, nil, "admin.web.robots_updated", "web.robots", "")
	http.Redirect(w, r, h.basePath()+"/web/robots?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) ConfigWebSecurity(w http.ResponseWriter, r *http.Request) {
	settings, err := h.currentSecuritySettings()
	if err != nil {
		h.webPageError(w, r, "/web/security", "load_failed")
		return
	}
	contact := ""
	for _, value := range settings.Contact {
		if strings.HasPrefix(value, "mailto:") {
			contact = strings.TrimPrefix(value, "mailto:")
			break
		}
	}
	if contact == "" {
		contact = h.cfg.Server.Contact.Security.Email
	}
	data := adminWebPageData{
		Contact: contact,
		Expires: settings.Expires.UTC().Format("2006-01-02"),
		Preview: h.webPreview(r, "security.txt"),
	}
	h.renderWebPage(w, r, "/web/security", data, webSaved(r), "")
}

func (h *AdminHandler) ConfigWebSecuritySave(w http.ResponseWriter, r *http.Request) {
	h.saveWebSecurity(w, r, "/web/security")
}

func (h *AdminHandler) saveWebSecurity(w http.ResponseWriter, r *http.Request, page string) {
	if err := r.ParseForm(); err != nil {
		h.webPageError(w, r, page, "invalid_form")
		return
	}
	address, err := mail.ParseAddress(strings.TrimSpace(r.FormValue("contact")))
	if err != nil || address.Address != strings.TrimSpace(r.FormValue("contact")) {
		h.webPageError(w, r, page, "invalid_contact")
		return
	}
	date, err := time.Parse("2006-01-02", r.FormValue("expires"))
	if err != nil || !date.After(time.Now().UTC().Add(-24*time.Hour)) {
		h.webPageError(w, r, page, "invalid_expiration")
		return
	}
	settings := adminSecuritySettings{Contact: []string{"mailto:" + address.Address}, Expires: date.UTC().Add(23*time.Hour + 59*time.Minute + 59*time.Second)}
	if err := validateSecuritySettings(settings); err != nil {
		h.webPageError(w, r, page, "invalid_contact")
		return
	}
	contacts, _ := json.Marshal(settings.Contact)
	if err := h.setWebRawValue("web.security.contact", string(contacts)); err != nil {
		h.webPageError(w, r, page, "save_failed")
		return
	}
	if err := h.setWebRawValue("web.security.expires", settings.Expires.Format(time.RFC3339)); err != nil {
		h.webPageError(w, r, page, "save_failed")
		return
	}
	h.recordAudit(r, nil, "admin.web.security_updated", "web.security", "")
	http.Redirect(w, r, h.basePath()+page+"?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) ConfigWebWellKnown(w http.ResponseWriter, r *http.Request) {
	rows := h.wellKnownRows(r)
	entry := r.URL.Query().Get("entry")
	data := adminWebPageData{Rows: rows, PreviewEntry: entry, PreviewSelected: entry != ""}
	if data.PreviewSelected {
		data.Preview = h.webPreview(r, entry)
		if data.Preview == "" {
			data.Preview = webPageText(r, "entry_unavailable")
		}
	}
	h.renderWebPage(w, r, "/web/well-known", data, "", "")
}

func (h *AdminHandler) wellKnownRows(r *http.Request) []adminWellKnownRow {
	pgpEnabled := h.pgpManager != nil
	if pgpEnabled {
		_, err := h.pgpManager.PublicKey()
		pgpEnabled = err == nil
	}
	rows := []adminWellKnownRow{
		{Name: "security.txt", Path: "/.well-known/security.txt", Enabled: true, Source: webPageText(r, "source_generated")},
		{Name: "llms.txt", Path: "/.well-known/llms.txt", Enabled: true, Source: webPageText(r, "source_generated_override")},
		{Name: "pgp-key.asc", Path: "/.well-known/pgp-key.asc", Enabled: pgpEnabled, Source: webPageText(r, "source_config")},
		{Name: "change-password", Path: "/.well-known/change-password", Enabled: h.cfg.Server.Users.Enabled, Source: webPageText(r, "source_redirect")},
		{Name: "acme-challenge", Path: "/.well-known/acme-challenge/{token}", Enabled: h.cfg.Server.SSL.LetsEncrypt.Enabled, Source: webPageText(r, "source_dynamic")},
		{Name: "caslink", Path: "/.well-known/caslink", Enabled: h.cfg.Server.Features.Federation.Enabled, Source: webPageText(r, "source_dynamic")},
	}
	for i := range rows {
		rows[i].PublicURL = config.PathWithBaseURL(r, h.cfg.Server.BaseURL, rows[i].Path)
		rows[i].Navigable = rows[i].Enabled && !strings.Contains(rows[i].Path, "{")
		rows[i].PreviewURL = h.basePath() + "/web/well-known?entry=" + url.QueryEscape(rows[i].Name)
		if rows[i].Enabled {
			rows[i].Status = webPageText(r, "available")
		} else {
			rows[i].Status = webPageText(r, "unavailable")
		}
	}
	return rows
}

func (h *AdminHandler) renderWebPage(w http.ResponseWriter, r *http.Request, page string, values adminWebPageData, flash, errorKey string) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	if h.renderer == nil {
		http.Error(w, i18n.Tr(r, "admin_config.renderer_unavailable"), http.StatusInternalServerError)
		return
	}
	values.adminPageData = h.adminTemplateData(r, admin, webPageText(r, pageTitleKey(page)), page)
	values.Flash = flash
	if errorKey != "" {
		values.Error = webPageText(r, errorKey)
	}
	h.renderer.Render(w, "template/admin"+page+".tmpl", values)
}

func (h *AdminHandler) webPreview(r *http.Request, name string) string {
	if h.wellKnownPreview == nil {
		return ""
	}
	body, _, err := h.wellKnownPreview(r, name)
	if err != nil {
		return ""
	}
	return string(body)
}

func (h *AdminHandler) webPageError(w http.ResponseWriter, r *http.Request, page, key string) {
	h.renderWebPage(w, r, page, adminWebPageData{}, "", key)
}

func webPageText(r *http.Request, key string) string {
	return i18n.Tr(r, "admin_config.ui.web_"+key)
}

func webSaved(r *http.Request) string {
	if r.URL.Query().Get("saved") == "1" {
		return webPageText(r, "saved")
	}
	return ""
}

func pageTitleKey(page string) string {
	switch page {
	case "/web/robots":
		return "robots_title"
	case "/web/security":
		return "security_title"
	case "/web/well-known":
		return "well_known_title"
	default:
		return "title"
	}
}

func splitWebLines(value string) []string {
	lines := strings.Split(strings.ReplaceAll(value, "\r\n", "\n"), "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}
