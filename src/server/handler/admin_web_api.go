package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/webappsgo/caslink/src/config"
)

const maxWebAPIBytes = 32 << 10

// ErrWellKnownEntryUnavailable signals that a well-known resource is not
// implemented or enabled for this server.
var ErrWellKnownEntryUnavailable = errors.New("well-known entry unavailable")

// WellKnownPreviewFunc returns the exact public representation for an
// implemented well-known entry using the current request's URL context.
type WellKnownPreviewFunc func(r *http.Request, name string) (body []byte, contentType string, err error)

// SetWellKnownPreviewFunc supplies the server-owned public renderer used by
// the admin preview endpoints.
func (h *AdminHandler) SetWellKnownPreviewFunc(preview WellKnownPreviewFunc) {
	h.wellKnownPreview = preview
}

type adminWebSettings struct {
	UI       config.UIConfig          `json:"ui"`
	CORS     string                   `json:"cors"`
	Security adminWebSecuritySettings `json:"security"`
	Headers  config.WebHeadersConfig  `json:"headers"`
	CSP      config.WebCSPConfig      `json:"csp"`
	Reports  config.WebReportsConfig  `json:"reports"`
	LLMS     config.LLMSConfig        `json:"llms"`
	Server   struct {
		Healthz struct {
			Root struct {
				Enabled bool `json:"enabled"`
			} `json:"root"`
		} `json:"healthz"`
		WellKnown map[string]bool `json:"well_known"`
	} `json:"server"`
}

type adminWebSecuritySettings struct {
	Keyservers []string `json:"keyservers"`
}

type adminRobotsSettings struct {
	Allow []string `json:"allow"`
	Deny  []string `json:"deny"`
}

type adminSecuritySettings struct {
	Contact []string  `json:"contact"`
	Expires time.Time `json:"expires"`
}

func (h *AdminHandler) pgpPublicKeyAvailable() bool {
	if h.pgpManager == nil {
		return false
	}
	_, err := h.pgpManager.PublicKey()
	return err == nil
}

func (h *AdminHandler) APIAdminWeb(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		jsonAdminOK(w, h.currentAdminWebSettings())
	case http.MethodPatch:
		var body adminWebSettings
		if !decodeWebAPIJSON(w, r, &body) {
			return
		}
		if err := h.saveAdminWebSettings(body); err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to save web settings.")
			return
		}
		h.recordAudit(r, nil, "admin.web.updated", "web", "")
		jsonAdminOK(w, map[string]bool{"saved": true})
	default:
		adminWebMethodNotAllowed(w)
	}
}

func (h *AdminHandler) APIAdminWebRobots(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		settings, err := h.currentRobotsSettings()
		if err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "LOAD_FAILED", "Unable to load robots.txt settings.")
			return
		}
		jsonAdminOK(w, settings)
		return
	}
	if r.Method != http.MethodPatch {
		adminWebMethodNotAllowed(w)
		return
	}
	var body adminRobotsSettings
	if !decodeWebAPIJSON(w, r, &body) {
		return
	}
	if err := validateRobotsSettings(body); err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTINGS", err.Error())
		return
	}
	if err := h.setWebValue("web.robots.allow", body.Allow); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to save robots.txt settings.")
		return
	}
	if err := h.setWebValue("web.robots.deny", body.Deny); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to save robots.txt settings.")
		return
	}
	h.recordAudit(r, nil, "admin.web.robots_updated", "web.robots", "")
	jsonAdminOK(w, map[string]bool{"saved": true})
}

func (h *AdminHandler) APIAdminWebRobotsPreview(w http.ResponseWriter, r *http.Request) {
	h.previewWellKnown(w, r, "robots.txt")
}

func (h *AdminHandler) APIAdminWebSecurity(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		settings, err := h.currentSecuritySettings()
		if err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "LOAD_FAILED", "Unable to load security.txt settings.")
			return
		}
		jsonAdminOK(w, settings)
		return
	}
	if r.Method != http.MethodPatch {
		adminWebMethodNotAllowed(w)
		return
	}
	var body adminSecuritySettings
	if !decodeWebAPIJSON(w, r, &body) {
		return
	}
	if err := validateSecuritySettings(body); err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTINGS", err.Error())
		return
	}
	contacts, _ := json.Marshal(body.Contact)
	if err := h.setWebRawValue("web.security.contact", string(contacts)); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to save security.txt settings.")
		return
	}
	if err := h.setWebRawValue("web.security.expires", body.Expires.UTC().Format(time.RFC3339)); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to save security.txt settings.")
		return
	}
	h.recordAudit(r, nil, "admin.web.security_updated", "web.security", "")
	jsonAdminOK(w, map[string]bool{"saved": true})
}

func (h *AdminHandler) APIAdminWebSecurityPreview(w http.ResponseWriter, r *http.Request) {
	h.previewWellKnown(w, r, "security.txt")
}

func (h *AdminHandler) APIAdminWellKnown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		adminWebMethodNotAllowed(w)
		return
	}
	rows := h.wellKnownRows(r)
	entries := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		entries = append(entries, map[string]any{
			"name": row.Name, "path": row.Path, "enabled": row.Enabled,
			"source": row.Source, "status": row.Status,
		})
	}
	jsonAdminOK(w, map[string]any{
		"entries": entries,
	})
}

func (h *AdminHandler) APIAdminWellKnownPreview(w http.ResponseWriter, r *http.Request) {
	h.previewWellKnown(w, r, chi.URLParam(r, "name"))
}

func (h *AdminHandler) previewWellKnown(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodGet {
		adminWebMethodNotAllowed(w)
		return
	}
	if name == "" || strings.Contains(name, "/") || h.wellKnownPreview == nil {
		jsonAdminErr(w, http.StatusNotFound, "NOT_FOUND", "Well-known entry is unavailable.")
		return
	}
	body, contentType, err := h.wellKnownPreview(r, name)
	if errors.Is(err, ErrWellKnownEntryUnavailable) {
		jsonAdminErr(w, http.StatusNotFound, "NOT_FOUND", "Well-known entry is unavailable.")
		return
	}
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "PREVIEW_FAILED", "Unable to render well-known entry.")
		return
	}
	w.Header().Set("Content-Type", contentType)
	_, _ = w.Write(body)
}

func (h *AdminHandler) currentAdminWebSettings() adminWebSettings {
	var out adminWebSettings
	web := h.cfg.Web
	out.UI, out.CORS = web.UI, web.CORS
	out.Security = adminWebSecuritySettings{Keyservers: web.Security.Keyservers}
	out.Headers, out.CSP, out.Reports, out.LLMS = web.Headers, web.CSP, web.Reports, web.LLMS
	out.Server.Healthz.Root.Enabled = h.cfg.Server.Healthz.Root.Enabled
	out.Server.WellKnown = map[string]bool{
		"security.txt":    true,
		"llms.txt":        true,
		"pgp-key.asc":     h.pgpPublicKeyAvailable(),
		"change-password": h.cfg.Server.Users.Enabled,
		"acme-challenge":  h.cfg.Server.SSL.LetsEncrypt.Enabled,
	}
	return out
}

func (h *AdminHandler) saveAdminWebSettings(v adminWebSettings) error {
	base := []string{"web"}
	values := []struct {
		key []string
		val any
	}{
		{append(append([]string{}, base...), "ui", "theme"), v.UI.Theme},
		{append(append([]string{}, base...), "ui", "accent"), v.UI.Accent},
		{append(append([]string{}, base...), "cors"), v.CORS},
		{append(append([]string{}, base...), "security", "keyservers"), v.Security.Keyservers},
		{append(append([]string{}, base...), "headers", "honor_sec_gpc"), v.Headers.HonorSecGPC},
		{append(append([]string{}, base...), "headers", "honor_dnt"), v.Headers.HonorDNT},
		{append(append([]string{}, base...), "headers", "clear_site_data_on_logout"), v.Headers.ClearSiteDataOnLogout},
		{append(append([]string{}, base...), "headers", "clear_site_data_on_account_delete"), v.Headers.ClearSiteDataOnAccountDelete},
		{append(append([]string{}, base...), "headers", "clear_site_data_on_consent_withdrawal"), v.Headers.ClearSiteDataOnConsentWithdrawal},
		{append(append([]string{}, base...), "headers", "clear_site_data_execution_contexts"), v.Headers.ClearSiteDataExecutionContexts},
		{append(append([]string{}, base...), "csp", "reports_sample_rate"), v.CSP.ReportsSampleRate},
		{append(append([]string{}, base...), "reports", "rate_limit_per_minute"), v.Reports.RateLimitPerMinute},
		{append(append([]string{}, base...), "reports", "rate_limit_per_ip_burst"), v.Reports.RateLimitPerIPBurst},
		{append(append([]string{}, base...), "llms"), v.LLMS},
		{[]string{"server", "healthz", "root", "enabled"}, v.Server.Healthz.Root.Enabled},
	}
	for _, item := range values {
		if err := config.SetDropInValue(h.configDir, "web.yml", item.key, item.val); err != nil {
			return err
		}
	}
	h.cfg.Web.UI, h.cfg.Web.CORS = v.UI, v.CORS
	h.cfg.Web.Security.Keyservers = v.Security.Keyservers
	h.cfg.Web.Headers, h.cfg.Web.CSP = v.Headers, v.CSP
	h.webHeaders = v.Headers
	h.cfg.Web.Reports, h.cfg.Web.LLMS = v.Reports, v.LLMS
	h.cfg.Server.Healthz.Root.Enabled = v.Server.Healthz.Root.Enabled
	if h.updateRootHealthAlias != nil {
		h.updateRootHealthAlias(v.Server.Healthz.Root.Enabled)
	}
	return nil
}

func (h *AdminHandler) currentRobotsSettings() (adminRobotsSettings, error) {
	out := adminRobotsSettings{Allow: []string{"/", "/api"}, Deny: []string{"/server/{admin_path}"}}
	for key, target := range map[string]*[]string{"web.robots.allow": &out.Allow, "web.robots.deny": &out.Deny} {
		value, found, err := h.getWebValue(key)
		if err != nil {
			return out, err
		}
		if found {
			if err := json.Unmarshal([]byte(value), target); err != nil {
				return out, err
			}
		}
	}
	return out, nil
}

func (h *AdminHandler) currentSecuritySettings() (adminSecuritySettings, error) {
	out := adminSecuritySettings{Contact: []string{}, Expires: time.Now().UTC().AddDate(1, 0, 0)}
	if value, found, err := h.getWebValue("web.security.contact"); err != nil {
		return out, err
	} else if found {
		if err := json.Unmarshal([]byte(value), &out.Contact); err != nil {
			return out, err
		}
	}
	if value, found, err := h.getWebValue("web.security.expires"); err != nil {
		return out, err
	} else if found {
		parsed, err := time.Parse(time.RFC3339, value)
		if err != nil {
			return out, err
		}
		out.Expires = parsed
	}
	return out, nil
}

func (h *AdminHandler) getWebValue(key string) (string, bool, error) {
	if h.store == nil {
		return "", false, fmt.Errorf("config store unavailable")
	}
	return h.store.GetConfigValue(key)
}

func (h *AdminHandler) setWebValue(key string, values []string) error {
	encoded, err := json.Marshal(values)
	if err != nil {
		return err
	}
	return h.setWebRawValue(key, string(encoded))
}

func (h *AdminHandler) setWebRawValue(key, value string) error {
	if h.store == nil {
		return fmt.Errorf("config store unavailable")
	}
	return h.store.SetConfigValue(key, value, "api")
}

func decodeWebAPIJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxWebAPIBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil || decoder.Decode(new(any)) != io.EOF {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Invalid web settings.")
		return false
	}
	return true
}

func validateRobotsSettings(v adminRobotsSettings) error {
	for _, path := range append(append([]string{}, v.Allow...), v.Deny...) {
		if path == "" || len(path) > 2048 || !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "\r\n") {
			return fmt.Errorf("robots paths must be absolute URL paths without line breaks")
		}
	}
	return nil
}

func validateSecuritySettings(v adminSecuritySettings) error {
	if len(v.Contact) == 0 {
		return fmt.Errorf("at least one security contact is required")
	}
	if v.Expires.IsZero() || v.Expires.Location() == nil {
		return fmt.Errorf("expires must be an RFC 3339 timestamp")
	}
	for _, contact := range v.Contact {
		if len(contact) > 2048 || strings.ContainsAny(contact, "\r\n") {
			return fmt.Errorf("security contact is invalid")
		}
		if strings.HasPrefix(contact, "mailto:") {
			if _, err := mail.ParseAddress(strings.TrimPrefix(contact, "mailto:")); err != nil {
				return fmt.Errorf("security contact email is invalid")
			}
			continue
		}
		u, err := url.Parse(contact)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("security contacts must be mailto or absolute HTTP URLs")
		}
	}
	return nil
}

func adminWebMethodNotAllowed(w http.ResponseWriter) {
	jsonAdminErr(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
}
