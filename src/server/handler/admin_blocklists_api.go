package handler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
)

var blocklistSourceName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

type blocklistSettingsPatch struct {
	Enabled       *bool   `json:"enabled"`
	AutoUpdate    *bool   `json:"auto_update"`
	Action        *string `json:"action"`
	RejectMessage *string `json:"reject_message"`
	LogBlocked    *bool   `json:"log_blocked"`
}

func (h *AdminHandler) APIBlocklists(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		h.apiBlocklistsGet(w, r)
		return
	}
	if r.Method == http.MethodPatch {
		h.apiBlocklistsPatch(w, r)
		return
	}
	respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "errors.method_not_allowed"))
}
func (h *AdminHandler) requireBlocklistAdmin(w http.ResponseWriter, r *http.Request) bool {
	if adminActorID(r) == nil && h.getAdminFromSession(r) == nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return false
	}
	return true
}
func (h *AdminHandler) apiBlocklistsGet(w http.ResponseWriter, r *http.Request) {
	if !h.requireBlocklistAdmin(w, r) {
		return
	}
	policy := h.cfg.Server.Security.Blocklists
	sources := []service.BlocklistSourceStats{}
	if h.blocklists != nil {
		sources = h.blocklists.Stats()
	}
	total := 0
	for _, source := range sources {
		total += source.RuleCount
	}
	blockedToday := 0
	if h.blocklists != nil {
		blockedToday = h.blocklists.BlockedToday()
	}
	jsonAdminOK(w, map[string]any{"enabled": policy.Enabled, "action": policy.Action, "auto_update": policy.AutoUpdate, "reject_message": policy.RejectMessage, "log_blocked": policy.LogBlocked, "total_rules": total, "blocked_today": blockedToday, "sources": sources})
}
func (h *AdminHandler) apiBlocklistsPatch(w http.ResponseWriter, r *http.Request) {
	if !h.requireBlocklistAdmin(w, r) {
		return
	}
	var patch blocklistSettingsPatch
	if !decodeBlocklistBody(w, r, &patch) {
		return
	}
	policy := h.cfg.Server.Security.Blocklists
	if patch.Enabled != nil {
		policy.Enabled = *patch.Enabled
	}
	if patch.AutoUpdate != nil {
		policy.AutoUpdate = *patch.AutoUpdate
	}
	if patch.Action != nil {
		policy.Action = strings.TrimSpace(*patch.Action)
	}
	if patch.RejectMessage != nil {
		policy.RejectMessage = *patch.RejectMessage
	}
	if patch.LogBlocked != nil {
		policy.LogBlocked = *patch.LogBlocked
	}
	if policy.Action != "reject" && policy.Action != "drop" {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "admin.blocklists_page.invalid_request"))
		return
	}
	if len(policy.RejectMessage) > 512 {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "admin.blocklists_page.invalid_request"))
		return
	}
	values := map[string]any{"server.security.blocklists.enabled": policy.Enabled, "server.security.blocklists.auto_update": policy.AutoUpdate, "server.security.blocklists.action": policy.Action, "server.security.blocklists.reject_message": policy.RejectMessage, "server.security.blocklists.log_blocked": policy.LogBlocked}
	if err := config.SetDropInValues(h.configDir, "security.yml", values); err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	h.cfg.Server.Security.Blocklists = policy
	if h.blocklists != nil {
		h.blocklists.SetPolicy(policy)
	}
	jsonAdminOK(w, map[string]any{"enabled": policy.Enabled, "auto_update": policy.AutoUpdate, "action": policy.Action, "reject_message": policy.RejectMessage, "log_blocked": policy.LogBlocked})
}
func (h *AdminHandler) APIBlocklistStats(w http.ResponseWriter, r *http.Request) {
	if !h.requireBlocklistAdmin(w, r) {
		return
	}
	if h.blocklists == nil {
		jsonAdminOK(w, map[string]any{"total_rules": 0, "sources": []any{}})
		return
	}
	sources := h.blocklists.Stats()
	total := 0
	for _, s := range sources {
		total += s.RuleCount
	}
	jsonAdminOK(w, map[string]any{"total_rules": total, "sources": sources})
}
func (h *AdminHandler) APIBlocklistCheck(w http.ResponseWriter, r *http.Request) {
	if !h.requireBlocklistAdmin(w, r) {
		return
	}
	raw := chi.URLParam(r, "ip")
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "admin.blocklists_page.invalid_ip"))
		return
	}
	blocked, lists, matched := false, []string{}, ""
	if h.blocklists != nil {
		blocked, lists, matched = h.blocklists.CheckIP(ip)
	}
	jsonAdminOK(w, map[string]any{"ip": ip.String(), "blocked": blocked, "matched_lists": lists, "matched_range": matched})
}
func (h *AdminHandler) APIBlocklistUpdate(w http.ResponseWriter, r *http.Request) {
	if !h.requireBlocklistAdmin(w, r) {
		return
	}
	if h.blocklists == nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	var body struct {
		Force bool `json:"force"`
	}
	if r.ContentLength != 0 {
		if !decodeBlocklistBody(w, r, &body) {
			return
		}
	}
	id := chi.URLParam(r, "id")
	var results any
	if id != "" {
		result := h.blocklists.Update(r.Context(), id, body.Force)
		if result.LastError == "source_not_found" {
			respondError(w, http.StatusNotFound, i18n.Tr(r, "admin.blocklists_page.source_not_found"))
			return
		}
		results = []any{result}
	} else {
		results = h.blocklists.UpdateAll(r.Context(), body.Force)
	}
	jsonAdminOK(w, map[string]any{"started": true, "results": results})
}

type blocklistSourceWrite struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	URL     string `json:"url"`
	Format  string `json:"format"`
	Enabled *bool  `json:"enabled"`
}

type blocklistSourcePatch struct {
	ID      json.RawMessage `json:"id"`
	Type    string          `json:"type"`
	URL     string          `json:"url"`
	Format  string          `json:"format"`
	Enabled *bool           `json:"enabled"`
}

func (h *AdminHandler) APIBlocklistSource(w http.ResponseWriter, r *http.Request) {
	if !h.requireBlocklistAdmin(w, r) {
		return
	}
	id := chi.URLParam(r, "id")
	policy := h.cfg.Server.Security.Blocklists
	index := -1
	for i, source := range policy.ExtraSources {
		if source.ID == id {
			index = i
			break
		}
	}
	if r.Method == http.MethodPost {
		var source blocklistSourceWrite
		if !decodeBlocklistBody(w, r, &source) {
			return
		}
		source.ID = strings.TrimSpace(source.ID)
		if !blocklistSourceName.MatchString(source.ID) || source.ID == "firehol_level1" {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "admin.blocklists_page.invalid_source"))
			return
		}
		if index >= 0 || hasBlocklistSource(policy.ExtraSources, source.ID) {
			respondError(w, http.StatusConflict, i18n.Tr(r, "admin.blocklists_page.source_exists"))
			return
		}
		if source.Enabled == nil {
			enabled := true
			source.Enabled = &enabled
		}
		if source.Format == "" {
			source.Format = "auto"
		}
		entry, ok := h.validBlocklistSource(r, source)
		if !ok {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "admin.blocklists_page.invalid_source"))
			return
		}
		policy.ExtraSources = append(policy.ExtraSources, entry)
		if !h.saveBlocklistPolicy(w, r, policy) {
			return
		}
		w.WriteHeader(http.StatusCreated)
		jsonAdminOK(w, blocklistSourceResponse(entry))
		return
	}
	if index < 0 {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "admin.blocklists_page.source_not_found"))
		return
	}
	if r.Method == http.MethodDelete {
		policy.ExtraSources = append(policy.ExtraSources[:index], policy.ExtraSources[index+1:]...)
		if !h.saveBlocklistPolicy(w, r, policy) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPatch {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "errors.method_not_allowed"))
		return
	}
	var patch blocklistSourcePatch
	if !decodeBlocklistBody(w, r, &patch) {
		return
	}
	if len(patch.ID) > 0 {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "admin.blocklists_page.invalid_request"))
		return
	}
	current := policy.ExtraSources[index]
	if patch.Type != "" {
		current.Type = strings.TrimSpace(patch.Type)
	}
	if patch.URL != "" {
		current.URL = strings.TrimSpace(patch.URL)
	}
	if patch.Format != "" {
		current.Format = strings.TrimSpace(patch.Format)
	}
	if patch.Enabled != nil {
		current.Enabled = patch.Enabled
	}
	entry, ok := h.validBlocklistSource(r, blocklistSourceWrite{ID: id, Type: current.Type, URL: current.URL, Format: current.Format, Enabled: current.Enabled})
	if !ok {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "admin.blocklists_page.invalid_source"))
		return
	}
	if h.blocklists != nil && (entry.Type != current.Type || entry.Format != current.Format) {
		if err := h.blocklists.ValidateSourceData(id, entry.Type, entry.Format); err != nil {
			respondError(w, http.StatusConflict, i18n.Tr(r, "admin.blocklists_page.invalid_source"))
			return
		}
	}
	policy.ExtraSources[index] = entry
	if !h.saveBlocklistPolicy(w, r, policy) {
		return
	}
	jsonAdminOK(w, blocklistSourceResponse(entry))
}

func decodeBlocklistBody(w http.ResponseWriter, r *http.Request, target any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			respondError(w, http.StatusRequestEntityTooLarge, i18n.Tr(r, "errors.bad_request"))
		} else {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		}
		return false
	}
	var extra any
	if err := decoder.Decode(&extra); err == nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return false
	} else if err != io.EOF {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return false
	}
	return true
}

func (h *AdminHandler) validBlocklistSource(r *http.Request, source blocklistSourceWrite) (config.BlocklistExtraSource, bool) {
	typ := strings.ToLower(strings.TrimSpace(source.Type))
	format := strings.ToLower(strings.TrimSpace(source.Format))
	if format == "" {
		format = "auto"
	}
	if (typ != "ip" && typ != "domain") || (format != "auto" && format != "plain" && format != "cidr" && format != "hosts") || (format != "auto" && format != "plain" && typ != "ip") {
		return config.BlocklistExtraSource{}, false
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if service.ValidateBlocklistURL(ctx, source.URL) != nil {
		return config.BlocklistExtraSource{}, false
	}
	return config.BlocklistExtraSource{ID: source.ID, Type: typ, URL: strings.TrimSpace(source.URL), Format: format, Enabled: source.Enabled}, true
}

func (h *AdminHandler) saveBlocklistPolicy(w http.ResponseWriter, r *http.Request, policy config.BlocklistsConfig) bool {
	if err := config.SetDropInValues(h.configDir, "security.yml", map[string]any{"server.security.blocklists.extra_sources": policy.ExtraSources}); err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return false
	}
	h.cfg.Server.Security.Blocklists = policy
	if h.blocklists != nil {
		h.blocklists.SetPolicy(policy)
	}
	return true
}

func hasBlocklistSource(sources []config.BlocklistExtraSource, name string) bool {
	for _, source := range sources {
		if source.ID == name {
			return true
		}
	}
	return false
}

func blocklistSourceResponse(source config.BlocklistExtraSource) map[string]any {
	return map[string]any{"id": source.ID, "type": source.Type, "url": source.URL, "format": source.Format, "enabled": source.IsEnabled()}
}
