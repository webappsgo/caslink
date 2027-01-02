package handler

import (
	"fmt"
	"html/template"
	"net/http"
	"net/netip"
	"strings"
	"time"

	commonformat "github.com/webappsgo/caslink/src/common/format"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
)

func (h *AdminHandler) renderBlocklistsPage(w http.ResponseWriter, r *http.Request, flash, errMsg string) {
	policy := h.cfg.Server.Security.Blocklists
	sources := []service.BlocklistSourceStats{}
	if h.blocklists != nil {
		sources = h.blocklists.Stats()
	}
	totalRules := 0
	blockedToday := 0
	var latest time.Time
	for _, source := range sources {
		totalRules += source.RuleCount
		if source.LastUpdated != nil && source.LastUpdated.After(latest) {
			latest = *source.LastUpdated
		}
	}
	if h.blocklists != nil {
		blockedToday = h.blocklists.BlockedToday()
	}
	csrf := template.HTMLEscapeString(csrfTokenFromRequest(r))
	actionURL := template.HTMLEscapeString(h.basePath() + "/network/blocklists")
	var content strings.Builder
	f := func(format string, args ...any) { _, _ = fmt.Fprintf(&content, format, args...) }
	f(`<h1 class="page-title">%s</h1>`, template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.title")))
	f(`<section class="section-card" aria-labelledby="blocklists-details"><h2 id="blocklists-details">%s</h2><p>%s</p><dl class="info-list">`, template.HTMLEscapeString(i18n.Tr(r, "common.details")), template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.description")))
	f(`<dt>%s</dt><dd>%s</dd><dt>%s</dt><dd>%s</dd>`, template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.total_rules")), commonformat.Count(i18n.LangFromContext(r.Context()), int64(totalRules)), template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.blocked_today")), commonformat.Count(i18n.LangFromContext(r.Context()), int64(blockedToday)))
	lastUpdated := i18n.Tr(r, "admin.blocklists_page.source_never_updated")
	if !latest.IsZero() {
		lastUpdated = requestTimestamp(r, latest)
	}
	f(`<dt>%s</dt><dd>%s</dd></dl>`, template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.last_updated")), template.HTMLEscapeString(lastUpdated))
	f(`</section><section class="section-card" aria-labelledby="blocklists-settings"><h2 id="blocklists-settings">%s</h2><form method="post" action="%s"><input type="hidden" name="csrf_token" value="%s">`, template.HTMLEscapeString(i18n.Tr(r, "common.settings")), actionURL, csrf)
	f(`<label><input type="hidden" name="enabled" value="0"><input type="checkbox" name="enabled" value="1"%s> %s</label>`, checked(policy.Enabled), template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.enabled")))
	f(`<label><input type="hidden" name="auto_update" value="0"><input type="checkbox" name="auto_update" value="1"%s> %s</label>`, checked(policy.AutoUpdate), template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.auto_update")))
	f(`<label for="blocklist-action">%s</label><select id="blocklist-action" name="policy_action"><option value="reject"%s>%s</option><option value="drop"%s>%s</option></select>`, template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.action")), selected(policy.Action == "reject"), template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.action_reject")), selected(policy.Action == "drop"), template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.action_drop")))
	f(`<label for="blocklist-reject-message">%s</label><input id="blocklist-reject-message" name="reject_message" maxlength="512" value="%s">`, template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.reject_message")), template.HTMLEscapeString(jsonutil.SanitizeText(policy.RejectMessage, "message")))
	f(`<label><input type="hidden" name="log_blocked" value="0"><input type="checkbox" name="log_blocked" value="1"%s> %s</label>`, checked(policy.LogBlocked), template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.log_blocked")))
	f(`<button class="btn btn-primary" type="submit">%s</button></form>`, template.HTMLEscapeString(i18n.Tr(r, "common.save_all")))
	f(`<form method="post" action="%s/update"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-secondary" type="submit">%s</button></form></section>`, actionURL, csrf, template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.update_all_now")))
	f(`<section class="section-card" aria-labelledby="blocklists-sources"><h2 id="blocklists-sources">%s</h2>`, template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.sources")))
	for _, source := range sources {
		lang := i18n.LangFromContext(r.Context())
		sourceName := jsonutil.SanitizeText(source.Name, "")
		sourceURL := jsonutil.SanitizeText(source.URL, "url")
		f(`<article><h3>%s</h3><p><a href="%s">%s</a></p><p>%s · %s · %s: %s · %s: %s · %s · %s</p>`, template.HTMLEscapeString(sourceName), template.HTMLEscapeString(sourceURL), template.HTMLEscapeString(sourceURL), template.HTMLEscapeString(i18n.Trf(r, "admin.blocklists_page.source_rules", "count", commonformat.Count(lang, int64(source.RuleCount)))), template.HTMLEscapeString(i18n.Trf(r, "admin.blocklists_page.source_skipped", "count", commonformat.Count(lang, int64(source.SkippedEntries)))), template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.source_type")), template.HTMLEscapeString(blocklistSourceTypeLabel(r, source.Type)), template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.source_format")), template.HTMLEscapeString(jsonutil.SanitizeText(source.Format, "")), template.HTMLEscapeString(i18n.Trf(r, "admin.blocklists_page.source_size", "size", blocklistSize(lang, source.FileSize))), template.HTMLEscapeString(blocklistUpdatedLabel(r, source.LastUpdated)))
		if source.Message != "" {
			f(`<p role="status">%s</p>`, template.HTMLEscapeString(i18n.Trf(r, "admin.blocklists_page.source_error", "error", jsonutil.SanitizeText(source.Message, "message"))))
		}
		if source.Name == "firehol_level1" {
			f(`<p>%s</p></article>`, template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.builtin_readonly")))
			continue
		}
		f(`<form method="post" action="%s/sources/%s"><input type="hidden" name="csrf_token" value="%s"><label><input type="hidden" name="enabled" value="0"><input type="checkbox" name="enabled" value="1"%s> %s</label><label for="source-url-%s">%s</label><input id="source-url-%s" type="url" name="url" value="%s" required><label for="source-format-%s">%s</label><select id="source-format-%s" name="format"><option value="auto"%s>auto</option><option value="plain"%s>plain</option><option value="cidr"%s>cidr</option><option value="hosts"%s>hosts</option></select><button class="btn btn-secondary" type="submit">%s</button></form>`, actionURL, template.URLQueryEscaper(sourceName), csrf, checked(source.Enabled), template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.source_enabled")), template.HTMLEscapeString(sourceName), template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.source_url")), template.HTMLEscapeString(sourceName), template.HTMLEscapeString(sourceURL), template.HTMLEscapeString(sourceName), template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.source_format")), template.HTMLEscapeString(sourceName), selected(source.Format == "auto"), selected(source.Format == "plain"), selected(source.Format == "cidr"), selected(source.Format == "hosts"), template.HTMLEscapeString(i18n.Tr(r, "common.save")))
		f(`<form method="post" action="%s/update/%s"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-secondary" type="submit">%s</button></form>`, actionURL, template.URLQueryEscaper(sourceName), csrf, template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.update")))
		f(`<form method="post" action="%s/sources/%s/remove"><input type="hidden" name="csrf_token" value="%s"><label for="remove-source-%s">%s</label><input id="remove-source-%s" name="confirm" required><button class="btn btn-secondary" type="submit">%s</button></form></article>`, actionURL, template.URLQueryEscaper(sourceName), csrf, template.HTMLEscapeString(sourceName), template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.remove")), template.HTMLEscapeString(sourceName), template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.remove")))
	}
	f(`</section><section class="section-card" aria-labelledby="blocklists-add-source"><h2 id="blocklists-add-source">%s</h2><form method="post" action="%s/sources"><input type="hidden" name="csrf_token" value="%s">`, template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.add_source")), actionURL, csrf)
	f(`<label for="source-name">%s</label><input id="source-name" name="id" pattern="[a-z0-9][a-z0-9_-]{0,63}" maxlength="64" required>`, template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.source_name")))
	f(`<label for="source-type">%s</label><select id="source-type" name="type"><option value="ip">%s</option><option value="domain">%s</option></select>`, template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.source_type")), template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.type_ip")), template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.type_domain")))
	f(`<label for="source-url">%s</label><input type="url" id="source-url" name="url" required>`, template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.source_url")))
	f(`<label for="source-format">%s</label><select id="source-format" name="format"><option value="auto">%s</option><option value="plain">%s</option><option value="cidr">%s</option><option value="hosts">%s</option></select><label><input type="hidden" name="enabled" value="0"><input type="checkbox" name="enabled" value="1" checked> %s</label>`, template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.source_format")), template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.format_auto")), template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.format_plain")), template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.format_cidr")), template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.format_hosts")), template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.source_enabled")))
	f(`<button class="btn btn-primary" type="submit">%s</button></form></section>`, template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.add")))
	f(`<section class="section-card" aria-labelledby="blocklists-check-ip"><h2 id="blocklists-check-ip">%s</h2><form method="get" action="%s"><label for="blocklist-ip">%s</label><input id="blocklist-ip" name="check_ip" inputmode="numeric" value="%s"><button class="btn btn-secondary" type="submit">%s</button></form>`, template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.check_ip")), actionURL, template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.check_ip")), template.HTMLEscapeString(r.URL.Query().Get("check_ip")), template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.check")))
	if raw := strings.TrimSpace(r.URL.Query().Get("check_ip")); raw != "" {
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			f(`<p role="alert">%s</p>`, template.HTMLEscapeString(i18n.Tr(r, "admin.blocklists_page.invalid_ip")))
		} else {
			blocked, names, matched := false, []string{}, ""
			if h.blocklists != nil {
				blocked, names, matched = h.blocklists.CheckIP(ip)
			}
			if blocked {
				f(`<p role="status">%s</p>`, template.HTMLEscapeString(i18n.Trf(r, "admin.blocklists_page.check_result_blocked", "ip", ip.String(), "lists", strings.Join(names, ", "), "range", matched)))
			} else {
				f(`<p role="status">%s</p>`, template.HTMLEscapeString(i18n.Trf(r, "admin.blocklists_page.check_result_not_blocked", "ip", ip.String())))
			}
		}
	}
	f(`</section>`)
	h.adminLayout(w, r, i18n.Tr(r, "admin.blocklists_page.title"), "/network/blocklists", template.HTML(content.String()), flash, errMsg)
}

func (h *AdminHandler) saveBlocklistsPage(w http.ResponseWriter, r *http.Request, action, sourceName string) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		h.renderBlocklistsPage(w, r, "", i18n.Tr(r, "admin.blocklists_page.invalid_request"))
		return
	}
	policy := h.cfg.Server.Security.Blocklists
	admin := h.getAdminFromSession(r)
	var actor *int64
	if admin != nil {
		actor = &admin.ID
	}
	redirect := h.basePath() + "/network/blocklists?saved=1"
	switch action {
	case "settings":
		var valid bool
		policy.Enabled, valid = blocklistFormBool(r, "enabled")
		if !valid {
			h.renderBlocklistsPage(w, r, "", i18n.Tr(r, "admin.blocklists_page.invalid_request"))
			return
		}
		policy.AutoUpdate, valid = blocklistFormBool(r, "auto_update")
		if !valid {
			h.renderBlocklistsPage(w, r, "", i18n.Tr(r, "admin.blocklists_page.invalid_request"))
			return
		}
		policy.Action = r.FormValue("policy_action")
		if policy.Action != "reject" && policy.Action != "drop" {
			h.renderBlocklistsPage(w, r, "", i18n.Tr(r, "admin.blocklists_page.invalid_request"))
			return
		}
		policy.RejectMessage = r.FormValue("reject_message")
		if policy.RejectMessage != h.cfg.Server.Security.Blocklists.RejectMessage && policy.RejectMessage == jsonutil.SanitizeText(h.cfg.Server.Security.Blocklists.RejectMessage, "message") {
			policy.RejectMessage = h.cfg.Server.Security.Blocklists.RejectMessage
		}
		if len(policy.RejectMessage) > 512 {
			h.renderBlocklistsPage(w, r, "", i18n.Tr(r, "admin.blocklists_page.invalid_request"))
			return
		}
		policy.LogBlocked, valid = blocklistFormBool(r, "log_blocked")
		if !valid {
			h.renderBlocklistsPage(w, r, "", i18n.Tr(r, "admin.blocklists_page.invalid_request"))
			return
		}
		if !h.persistBlocklistsPage(w, r, policy) {
			return
		}
	case "add-source":
		name := strings.TrimSpace(r.FormValue("id"))
		if hasBlocklistSource(policy.ExtraSources, name) {
			h.renderBlocklistsPage(w, r, "", i18n.Tr(r, "admin.blocklists_page.source_exists"))
			return
		}
		enabled, valid := blocklistFormBool(r, "enabled")
		if !valid {
			h.renderBlocklistsPage(w, r, "", i18n.Tr(r, "admin.blocklists_page.invalid_request"))
			return
		}
		source, ok := h.validBlocklistSource(r, blocklistSourceWrite{ID: name, Type: r.FormValue("type"), URL: r.FormValue("url"), Format: r.FormValue("format"), Enabled: &enabled})
		if !blocklistSourceName.MatchString(name) || name == "firehol_level1" || !ok {
			h.renderBlocklistsPage(w, r, "", i18n.Tr(r, "admin.blocklists_page.invalid_source"))
			return
		}
		policy.ExtraSources = append(policy.ExtraSources, source)
		if !h.persistBlocklistsPage(w, r, policy) {
			return
		}
		h.recordAudit(r, actor, "blocklist.source_added", "blocklist:"+name, "url="+source.URL)
	case "toggle-source", "remove-source", "update-source":
		name := sourceName
		if name == "firehol_level1" {
			h.renderBlocklistsPage(w, r, "", i18n.Tr(r, "admin.blocklists_page.builtin_readonly"))
			return
		}
		index := -1
		for i, source := range policy.ExtraSources {
			if source.ID == name {
				index = i
				break
			}
		}
		if index < 0 {
			h.renderBlocklistsPage(w, r, "", i18n.Tr(r, "admin.blocklists_page.source_not_found"))
			return
		}
		switch action {
		case "toggle-source":
			enabled, valid := blocklistFormBool(r, "enabled")
			if !valid {
				h.renderBlocklistsPage(w, r, "", i18n.Tr(r, "admin.blocklists_page.invalid_request"))
				return
			}
			urlValue := r.FormValue("url")
			storedURL := policy.ExtraSources[index].URL
			if urlValue != storedURL && urlValue == jsonutil.SanitizeText(storedURL, "url") {
				urlValue = storedURL
			}
			updated, valid := h.validBlocklistSource(r, blocklistSourceWrite{ID: policy.ExtraSources[index].ID, Type: policy.ExtraSources[index].Type, URL: urlValue, Format: r.FormValue("format"), Enabled: &enabled})
			if !valid {
				h.renderBlocklistsPage(w, r, "", i18n.Tr(r, "admin.blocklists_page.invalid_source"))
				return
			}
			policy.ExtraSources[index] = updated
			if !h.persistBlocklistsPage(w, r, policy) {
				return
			}
		case "remove-source":
			if r.FormValue("confirm") != name {
				h.renderBlocklistsPage(w, r, "", i18n.Tr(r, "admin.blocklists_page.invalid_request"))
				return
			}
			policy.ExtraSources = append(policy.ExtraSources[:index], policy.ExtraSources[index+1:]...)
			if !h.persistBlocklistsPage(w, r, policy) {
				return
			}
			h.recordAudit(r, actor, "blocklist.source_removed", "blocklist:"+name, "")
		case "update-source":
			if h.blocklists == nil {
				h.renderBlocklistsPage(w, r, "", i18n.Tr(r, "admin.blocklists_page.update_failed"))
				return
			}
			result := h.blocklists.Update(r.Context(), name, true)
			if result.Status == "error" {
				h.recordAudit(r, actor, "blocklist.update_failed", "blocklist:"+name, result.ErrorCode)
				h.renderBlocklistsPage(w, r, "", i18n.Trf(r, "admin.blocklists_page.update_failed", "error", result.Message))
				return
			}
			h.recordAudit(r, actor, "blocklist.updated", "blocklist:"+name, fmt.Sprintf("rule_count=%d", result.RuleCount))
		}
	case "update-all":
		if h.blocklists == nil {
			h.renderBlocklistsPage(w, r, "", i18n.Tr(r, "admin.blocklists_page.update_failed"))
			return
		}
		for _, result := range h.blocklists.UpdateAll(r.Context(), true) {
			if result.Status == "error" {
				h.recordAudit(r, actor, "blocklist.update_failed", "blocklist:"+result.Name, result.ErrorCode)
			} else {
				h.recordAudit(r, actor, "blocklist.updated", "blocklist:"+result.Name, fmt.Sprintf("rule_count=%d", result.RuleCount))
			}
		}
	default:
		h.renderBlocklistsPage(w, r, "", i18n.Tr(r, "admin.blocklists_page.invalid_request"))
		return
	}
	http.Redirect(w, r, redirect, http.StatusSeeOther)
}

func (h *AdminHandler) persistBlocklistsPage(w http.ResponseWriter, r *http.Request, policy config.BlocklistsConfig) bool {
	values := map[string]any{
		"security.blocklists.enabled":        policy.Enabled,
		"security.blocklists.auto_update":    policy.AutoUpdate,
		"security.blocklists.action":         policy.Action,
		"security.blocklists.reject_message": policy.RejectMessage,
		"security.blocklists.log_blocked":    policy.LogBlocked,
		"security.blocklists.extra_sources":  policy.ExtraSources,
	}
	if err := config.SetDropInValues(h.configDir, "security.yml", values); err != nil {
		h.renderBlocklistsPage(w, r, "", i18n.Tr(r, "admin_config.save_failed"))
		return false
	}
	h.cfg.Server.Security.Blocklists = policy
	if h.blocklists != nil {
		h.blocklists.SetPolicy(policy)
	}
	return true
}

func checked(value bool) string {
	if value {
		return " checked"
	}
	return ""
}

func blocklistFormBool(r *http.Request, name string) (bool, bool) {
	values := r.Form[name]
	if len(values) == 0 {
		return false, true
	}
	value, err := config.ParseBool(values[len(values)-1], false)
	return value, err == nil
}

func selected(value bool) string {
	if value {
		return " selected"
	}
	return ""
}

func blocklistUpdatedLabel(r *http.Request, updated *time.Time) string {
	if updated == nil || updated.IsZero() {
		return i18n.Tr(r, "admin.blocklists_page.source_never_updated")
	}
	return i18n.Trf(r, "admin.blocklists_page.source_updated", "time", requestTimestamp(r, *updated))
}

func blocklistSourceTypeLabel(r *http.Request, kind string) string {
	if kind == "domain" {
		return i18n.Tr(r, "admin.blocklists_page.type_domain")
	}
	return i18n.Tr(r, "admin.blocklists_page.type_ip")
}

func blocklistSize(lang string, size int64) string {
	return commonformat.Size(lang, uint64(size))
}
