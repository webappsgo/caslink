package handler

import (
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
)

type urlSettingsResponse struct {
	URLDetection     config.URLDetectionConfig `json:"url_detection"`
	PublicOrigin     string                    `json:"public_origin"`
	DetectedDomains  []string                  `json:"detected_domains"`
	InferredWildcard string                    `json:"inferred_wildcard"`
}

func (h *AdminHandler) AdminURLSettings(w http.ResponseWriter, r *http.Request) {
	settings := h.urlSettings()
	tr := func(key string) string {
		return template.HTMLEscapeString(i18n.Tr(r, key))
	}
	notice := ""
	if h.cfg != nil && h.cfg.Server.PublicOrigin == "" && config.SchemeWithoutRequest(h.cfg.Server) == "http" {
		notice = `<p class="alert alert-warning" role="status">` + tr("admin.url_settings.http_origin_warning") + `</p>`
	}
	detectedDomains := strings.Join(settings.DetectedDomains, ", ")
	if detectedDomains == "" {
		detectedDomains = "—"
	}
	detectedDomainsText := template.HTMLEscapeString(i18n.Trf(r, "admin.url_settings.detected_domains", "domains", detectedDomains))
	inferredWildcard := settings.InferredWildcard
	if inferredWildcard == "" {
		inferredWildcard = "—"
	}
	inferredWildcardText := template.HTMLEscapeString(i18n.Trf(r, "admin.url_settings.inferred_wildcard", "domain", inferredWildcard))
	content := fmt.Sprintf(`<header class="page-header"><h1>%s</h1></header><section class="section-card" aria-labelledby="url-detection-settings"><h2 id="url-detection-settings">%s</h2><p class="page-description">%s</p>%s<form method="post" action="%s/url"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="url_detection.learning" value="0"><label><input type="checkbox" name="url_detection.learning" value="true"%s> %s</label><p class="help-text">%s</p><label for="min-samples">%s</label><input id="min-samples" type="number" name="url_detection.min_samples" min="1" value="%d" required aria-describedby="min-samples-help"><p id="min-samples-help" class="help-text">%s</p><label for="sample-window">%s</label><input id="sample-window" type="text" name="url_detection.sample_window" value="%s" required aria-describedby="sample-window-help"><p id="sample-window-help" class="help-text">%s</p><input type="hidden" name="url_detection.log_changes" value="0"><label><input type="checkbox" name="url_detection.log_changes" value="true"%s> %s</label><p class="help-text">%s</p><input type="hidden" name="url_detection.live_reload" value="0"><label><input type="checkbox" name="url_detection.live_reload" value="true"%s> %s</label><p class="help-text">%s</p><label for="public-origin">%s</label><input id="public-origin" type="url" name="public_origin" value="%s" aria-describedby="public-origin-help"><p id="public-origin-help" class="help-text">%s</p><div class="form-group"><span id="detected-domains-label">%s</span><output id="detected-domains" class="input break-anywhere" aria-labelledby="detected-domains-label" aria-live="polite">%s</output></div><div class="form-group"><span id="inferred-wildcard-label">%s</span><output id="inferred-wildcard" class="input break-anywhere" aria-labelledby="inferred-wildcard-label" aria-live="polite">%s</output></div><button class="btn btn-primary" type="submit">%s</button></form></section>`,
		tr("admin.url_settings.title"), tr("admin.url_settings.settings_title"), tr("admin.url_settings.description"), notice,
		template.HTMLEscapeString(h.basePath()), template.HTMLEscapeString(csrfTokenFromRequest(r)), checked(settings.URLDetection.Learning),
		tr("admin.url_settings.learn_public_origins"), tr("admin.url_settings.learn_public_origins_help"),
		tr("admin.url_settings.minimum_samples"), settings.URLDetection.MinSamples, tr("admin.url_settings.minimum_samples_help"),
		tr("admin.url_settings.sample_window"), template.HTMLEscapeString(settings.URLDetection.SampleWindow), tr("admin.url_settings.sample_window_help"),
		checked(settings.URLDetection.LogChanges), tr("admin.url_settings.log_changes"), tr("admin.url_settings.log_changes_help"),
		checked(settings.URLDetection.LiveReload), tr("admin.url_settings.apply_without_restart"), tr("admin.url_settings.apply_without_restart_help"),
		tr("admin.url_settings.fixed_public_origin"), template.HTMLEscapeString(settings.PublicOrigin), tr("admin.url_settings.fixed_public_origin_help"),
		tr("admin.url_settings.detected_domains_label"), detectedDomainsText,
		tr("admin.url_settings.inferred_wildcard_label"), inferredWildcardText, tr("common.save"))
	savedMessage := ""
	errorMessage := ""
	if r.URL.Query().Get("saved") == "1" {
		savedMessage = tr("admin.url_settings.saved")
	}
	if r.URL.Query().Get("error") == "1" {
		errorMessage = tr("admin.url_settings.save_failed")
	}
	h.adminLayout(w, r, tr("admin.url_settings.title"), "/url", template.HTML(content), savedMessage, errorMessage)
}

func (h *AdminHandler) AdminURLSettingsSave(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, h.basePath()+"/url?error=1", http.StatusSeeOther)
		return
	}
	settings := urlSettingsResponse{URLDetection: config.URLDetectionConfig{
		Learning: formBool(r, "url_detection.learning"), MinSamples: parseIntOrZero(r.FormValue("url_detection.min_samples")),
		SampleWindow: strings.TrimSpace(r.FormValue("url_detection.sample_window")), LogChanges: formBool(r, "url_detection.log_changes"), LiveReload: formBool(r, "url_detection.live_reload"),
	}, PublicOrigin: strings.TrimSpace(r.FormValue("public_origin"))}
	if err := validateURLSettings(settings); err != nil {
		http.Redirect(w, r, h.basePath()+"/url?error=1", http.StatusSeeOther)
		return
	}
	changed, err := h.saveURLSettings(settings)
	if err != nil {
		http.Redirect(w, r, h.basePath()+"/url?error=1", http.StatusSeeOther)
		return
	}
	if len(changed) > 0 {
		h.recordAudit(r, adminActorID(r), "config.updated", strings.Join(changed, ","), "")
	}
	http.Redirect(w, r, h.basePath()+"/url?saved=1", http.StatusSeeOther)
}

func parseIntOrZero(value string) int {
	parsed, _ := strconv.Atoi(strings.TrimSpace(value))
	return parsed
}

func (h *AdminHandler) APIAdminURLSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		jsonAdminOK(w, map[string]any{"settings": h.urlSettings()})
		return
	}
	if r.Method != http.MethodPatch {
		adminWebMethodNotAllowed(w)
		return
	}
	var body map[string]json.RawMessage
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	if err := decoder.Decode(&body); err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Invalid JSON body")
		return
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF || len(body) == 0 {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Invalid JSON body")
		return
	}
	current := h.urlSettings()
	for key, raw := range body {
		var value any
		if err := json.Unmarshal(raw, &value); err != nil {
			jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTING", "Invalid setting "+key)
			return
		}
		switch key {
		case "url_detection":
			var nested map[string]json.RawMessage
			if err := json.Unmarshal(raw, &nested); err != nil || len(nested) == 0 {
				jsonAdminErr(w, 400, "INVALID_SETTING", "Invalid setting server.url_detection")
				return
			}
			for nestedKey, nestedRaw := range nested {
				var err error
				switch nestedKey {
				case "learning":
					err = json.Unmarshal(nestedRaw, &current.URLDetection.Learning)
				case "min_samples":
					err = json.Unmarshal(nestedRaw, &current.URLDetection.MinSamples)
				case "sample_window":
					err = json.Unmarshal(nestedRaw, &current.URLDetection.SampleWindow)
				case "log_changes":
					err = json.Unmarshal(nestedRaw, &current.URLDetection.LogChanges)
				case "live_reload":
					err = json.Unmarshal(nestedRaw, &current.URLDetection.LiveReload)
				default:
					jsonAdminErr(w, 400, "UNKNOWN_SETTING", "Unknown setting server.url_detection."+nestedKey)
					return
				}
				if err != nil {
					jsonAdminErr(w, 400, "INVALID_SETTING", "Invalid setting server.url_detection."+nestedKey)
					return
				}
			}
		case "public_origin":
			if err := json.Unmarshal(raw, &current.PublicOrigin); err != nil {
				jsonAdminErr(w, 400, "INVALID_SETTING", "Invalid setting "+key)
				return
			}
		default:
			jsonAdminErr(w, http.StatusBadRequest, "UNKNOWN_SETTING", "Unknown setting "+key)
			return
		}
	}
	if err := validateURLSettings(current); err != nil {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
		return
	}
	changed, err := h.saveURLSettings(current)
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to save URL settings")
		return
	}
	if len(changed) > 0 {
		h.recordAudit(r, adminActorID(r), "config.updated", strings.Join(changed, ","), "")
	}
	jsonAdminOK(w, map[string]any{"settings": h.urlSettings()})
}

func (h *AdminHandler) urlSettings() urlSettingsResponse {
	if h.cfg == nil {
		return urlSettingsResponse{}
	}
	domains := append([]string(nil), h.cfg.Server.Domains...)
	domains = append(domains, config.LearnedPublicHosts()...)
	sort.Strings(domains)
	uniqueDomains := domains[:0]
	for _, domain := range domains {
		if len(uniqueDomains) == 0 || uniqueDomains[len(uniqueDomains)-1] != domain {
			uniqueDomains = append(uniqueDomains, domain)
		}
	}
	return urlSettingsResponse{URLDetection: h.cfg.Server.URLDetection, PublicOrigin: h.cfg.Server.PublicOrigin,
		DetectedDomains: uniqueDomains, InferredWildcard: config.GetWildcardDomain()}
}

func (h *AdminHandler) saveURLSettings(settings urlSettingsResponse) ([]string, error) {
	if h.cfg == nil {
		return nil, fmt.Errorf("configuration unavailable")
	}
	current := h.urlSettings()
	var changed []string
	if current.URLDetection.Learning != settings.URLDetection.Learning {
		changed = append(changed, "server.url_detection.learning")
	}
	if current.URLDetection.MinSamples != settings.URLDetection.MinSamples {
		changed = append(changed, "server.url_detection.min_samples")
	}
	if current.URLDetection.SampleWindow != settings.URLDetection.SampleWindow {
		changed = append(changed, "server.url_detection.sample_window")
	}
	if current.URLDetection.LogChanges != settings.URLDetection.LogChanges {
		changed = append(changed, "server.url_detection.log_changes")
	}
	if current.URLDetection.LiveReload != settings.URLDetection.LiveReload {
		changed = append(changed, "server.url_detection.live_reload")
	}
	if current.PublicOrigin != settings.PublicOrigin {
		changed = append(changed, "server.public_origin")
	}
	if len(changed) == 0 {
		return changed, nil
	}
	values := map[string]any{
		"server.url_detection.learning":      settings.URLDetection.Learning,
		"server.url_detection.min_samples":   settings.URLDetection.MinSamples,
		"server.url_detection.sample_window": settings.URLDetection.SampleWindow,
		"server.url_detection.log_changes":   settings.URLDetection.LogChanges,
		"server.url_detection.live_reload":   settings.URLDetection.LiveReload,
		"server.public_origin":               settings.PublicOrigin,
	}
	if err := config.SetDropInValues(h.configDir, "url.yml", values); err != nil {
		return nil, err
	}
	h.cfg.Server.URLDetection, h.cfg.Server.PublicOrigin = settings.URLDetection, settings.PublicOrigin
	config.ConfigureURLDetection(settings.URLDetection, h.cfg.Server.Domains...)
	return changed, nil
}

func validateURLSettings(settings urlSettingsResponse) error {
	if settings.URLDetection.MinSamples < 1 {
		return fmt.Errorf("server.url_detection.min_samples")
	}
	if duration, err := time.ParseDuration(settings.URLDetection.SampleWindow); err != nil || duration <= 0 {
		return fmt.Errorf("server.url_detection.sample_window")
	}
	if settings.PublicOrigin == "" {
		return nil
	}
	if !config.IsValidPublicOrigin(settings.PublicOrigin) {
		return fmt.Errorf("server.public_origin")
	}
	return nil
}
