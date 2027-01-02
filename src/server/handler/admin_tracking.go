package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/common/httpretry"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/config"
	servertracking "github.com/webappsgo/caslink/src/server/tracking"
)

var trackingProviders = []string{"none", "google", "matomo", "piwik", "owa", "fathom", "plausible", "umami", "simple", "cloudflare"}

func (h *AdminHandler) AdminTracking(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	t := func(key string) string { return template.HTMLEscapeString(i18n.T(lang, "admin.tracking."+key)) }
	cfg := h.cfg.Server.Tracking
	if requested := r.URL.Query().Get("type"); requested != "" {
		for _, provider := range trackingProviders {
			if requested == provider {
				cfg.Type = requested
				break
			}
		}
	}
	options := strings.Builder{}
	for _, provider := range trackingProviders {
		selected := ""
		if cfg.Type == provider || provider == "none" && cfg.Type == "" {
			selected = " selected"
		}
		label := servertracking.Name(provider)
		if provider == "none" {
			label = i18n.T(lang, "admin.tracking.none")
		}
		fmt.Fprintf(&options, `<option value="%s"%s>%s</option>`, template.HTMLEscapeString(provider), selected, template.HTMLEscapeString(label))
	}
	preview, _ := servertracking.Build(cfg, "/server/tracking.js")
	urlField := ""
	if cfg.Type == "matomo" || cfg.Type == "piwik" || cfg.Type == "owa" || cfg.Type == "umami" || cfg.Type == "fathom" || cfg.Type == "plausible" {
		urlField = fmt.Sprintf(`<label for="tracking_url">%s</label><input id="tracking_url" name="url" type="url" value="%s">`, t("url"), template.HTMLEscapeString(jsonutil.SanitizeText(cfg.URL, "url")))
	}
	testButton := ""
	if cfg.URL != "" {
		testButton = fmt.Sprintf(`<button class="btn btn-secondary" type="submit" formaction="%s/tracking/test">%s</button>`, template.HTMLEscapeString(h.basePath()), t("test_connection"))
	}
	content := fmt.Sprintf(`<h1 class="page-title">%s</h1><p>%s</p><section class="section-card"><form class="stack" method="post" action="%s/tracking"><input type="hidden" name="csrf_token" value="%s"><div class="form-group"><label for="tracking_type">%s</label><select id="tracking_type" name="type">%s</select></div><div class="form-actions"><button class="btn btn-secondary" type="submit" name="action" value="select">%s</button></div><div class="form-group"><label for="tracking_id">%s</label><input id="tracking_id" name="id" value="%s"></div>%s<div class="form-actions"><button class="btn btn-primary" type="submit" name="action" value="save">%s</button>%s</div></form></section><section class="section-card"><h2>%s</h2><pre tabindex="0"><code>%s</code></pre></section>`,
		t("title"), t("description"), template.HTMLEscapeString(h.basePath()), template.HTMLEscapeString(csrfTokenFromRequest(r)), t("provider"), options.String(), t("select_provider"), t("site_id"), template.HTMLEscapeString(cfg.ID), urlField, i18n.T(lang, "common.save"), testButton, t("preview"), template.HTMLEscapeString(jsonutil.SanitizeText(preview.Tags+preview.Body, "")))
	flash := ""
	if r.URL.Query().Get("saved") == "1" {
		flash = t("saved")
	}
	h.adminLayout(w, r, i18n.T(lang, "admin.tracking.title"), "/tracking", template.HTML(content), flash, "")
}

func (h *AdminHandler) AdminTrackingSave(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.T(lang, "admin.tracking.invalid"), http.StatusBadRequest)
		return
	}
	if r.FormValue("action") == "select" {
		http.Redirect(w, r, h.basePath()+"/tracking?type="+url.QueryEscape(r.FormValue("type")), http.StatusSeeOther)
		return
	}
	candidate := config.TrackingConfig{Type: r.FormValue("type"), ID: r.FormValue("id"), URL: r.FormValue("url")}
	if err := config.ValidateTracking(&candidate); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		h.adminLayout(w, r, i18n.T(lang, "admin.tracking.title"), "/tracking", "", "", i18n.T(lang, "admin.tracking.invalid"))
		return
	}
	if err := h.saveTracking(candidate); err != nil {
		h.adminLayout(w, r, i18n.T(lang, "admin.tracking.title"), "/tracking", "", "", i18n.T(lang, "admin.tracking.save_failed"))
		return
	}
	h.recordAudit(r, nil, "admin.tracking.updated", "server.tracking", candidate.Type)
	http.Redirect(w, r, h.basePath()+"/tracking?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) saveTracking(candidate config.TrackingConfig) error {
	if err := config.ValidateTracking(&candidate); err != nil {
		return err
	}
	if err := config.SetDropInValue(h.configDir, "privacy.yml", []string{"analytics"}, candidate); err != nil {
		return err
	}
	h.cfg.Server.Tracking = candidate
	return nil
}

func (h *AdminHandler) APIAdminTracking(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		respondJSON(w, http.StatusOK, map[string]any{"tracking": h.cfg.Server.Tracking, "providers": trackingProviders})
	case http.MethodPatch:
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		var candidate config.TrackingConfig
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&candidate); err != nil {
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid tracking configuration"})
			return
		}
		if err := h.saveTracking(candidate); err != nil {
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid tracking configuration"})
			return
		}
		h.recordAudit(r, nil, "admin.tracking.updated", "server.tracking", candidate.Type)
		respondJSON(w, http.StatusOK, map[string]any{"tracking": candidate})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (h *AdminHandler) AdminTrackingTest(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	parsed, err := url.Parse(strings.TrimSpace(r.FormValue("url")))
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.User != nil {
		http.Error(w, i18n.T(lang, "admin.tracking.invalid"), http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		http.Error(w, i18n.T(lang, "admin.tracking.connection_failed"), http.StatusBadRequest)
		return
	}
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := httpretry.DoRequest(client, req, 3, time.Second)
	if err != nil {
		http.Error(w, i18n.T(lang, "admin.tracking.connection_failed"), http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		http.Error(w, i18n.T(lang, "admin.tracking.connection_failed"), http.StatusBadGateway)
		return
	}
	http.Redirect(w, r, h.basePath()+"/tracking?tested=1", http.StatusSeeOther)
}
