package handler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
)

type adminSecuritySettingField struct {
	key   string
	label string
	kind  string
	min   string
}

var adminSecuritySettingFields = []adminSecuritySettingField{
	{key: "server.admin_path", label: "admin.settings.admin_path", kind: "text"},
	{key: "limit.read.requests", label: "admin.security.read_requests", kind: "number", min: "1"},
	{key: "limit.read.window", label: "admin.security.read_window", kind: "number", min: "1"},
	{key: "limit.write.requests", label: "admin.security.write_requests", kind: "number", min: "1"},
	{key: "limit.write.window", label: "admin.security.write_window", kind: "number", min: "1"},
	{key: "limit.health.requests", label: "admin.security.health_requests", kind: "number", min: "1"},
	{key: "limit.health.window", label: "admin.security.health_window", kind: "number", min: "1"},
	{key: "limit.strict.requests", label: "admin.security.strict_requests", kind: "number", min: "1"},
	{key: "limit.strict.window", label: "admin.security.strict_window", kind: "number", min: "1"},
	{key: "limit.auth_failures.requests", label: "admin.security.auth_failure_requests", kind: "number", min: "1"},
	{key: "limit.auth_failures.window", label: "admin.security.auth_failure_window", kind: "number", min: "1"},
	{key: "limit.auth_failures.prefix_requests", label: "admin.security.auth_prefix_requests", kind: "number", min: "1"},
	{key: "limit.auth_failures.global_requests", label: "admin.security.auth_global_requests", kind: "number", min: "1"},
	{key: "limit.file_upload.requests", label: "admin.security.upload_requests", kind: "number", min: "1"},
	{key: "limit.file_upload.window", label: "admin.security.upload_window", kind: "number", min: "1"},
	{key: "limit.global_burst", label: "admin.security.global_burst", kind: "number", min: "1"},
	{key: "web.cors", label: "admin.security.cors", kind: "text"},
	{key: "web.csp.enabled", label: "admin.security.csp_enabled", kind: "bool"},
	{key: "web.hsts.enabled", label: "admin.security.hsts_enabled", kind: "bool"},
	{key: "web.hsts.max_age_seconds", label: "admin.security.hsts_max_age", kind: "number", min: "0"},
	{key: "security.account_lockout.soft_lock_attempts", label: "admin.security.soft_lock_attempts", kind: "number", min: "1"},
	{key: "security.account_lockout.soft_lock_window", label: "admin_config.ui.soft_lock_window", kind: "number", min: "1"},
	{key: "security.account_lockout.soft_lock_duration", label: "admin_config.ui.soft_lock_duration", kind: "number", min: "1"},
	{key: "security.account_lockout.hard_lock_attempts", label: "admin.security.hard_lock_attempts", kind: "number", min: "1"},
	{key: "security.account_lockout.hard_lock_window", label: "admin_config.ui.hard_lock_window", kind: "number", min: "1"},
	{key: "security.account_lockout.hard_lock_duration", label: "admin_config.ui.hard_lock_duration", kind: "number", min: "1"},
	{key: "security.account_lockout.permanent_lock_attempts", label: "admin_config.ui.permanent_lock_attempts", kind: "number", min: "1"},
	{key: "security.account_lockout.permanent_lock_window", label: "admin_config.ui.permanent_lock_window", kind: "number", min: "1"},
	{key: "security.ip_block.enabled", label: "admin.security.enable_ip_blocking", kind: "bool"},
	{key: "security.ip_block.escalation", label: "admin.security.escalating_durations", kind: "bool"},
	{key: "security.ip_block.first_duration", label: "admin.security.first_block_duration", kind: "number", min: "1"},
	{key: "security.ip_block.max_duration", label: "admin_config.ui.maximum_block_duration", kind: "number", min: "1"},
}

func (h *AdminHandler) AdminSecuritySettingsPage(w http.ResponseWriter, r *http.Request) {
	if h.getAdminFromSession(r) == nil {
		http.Redirect(w, r, h.basePath(), http.StatusSeeOther)
		return
	}
	switch r.Method {
	case http.MethodGet:
		values, ok := h.readAdminSecuritySettings(w, r)
		if !ok {
			return
		}
		flash := ""
		if r.URL.Query().Get("saved") == "1" {
			flash = i18n.Tr(r, "admin_config.ui.settings_saved")
		}
		h.renderAdminSecuritySettingsPage(w, r, values, flash, "")
	case http.MethodPost:
		h.saveAdminSecuritySettingsPage(w, r)
	default:
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (h *AdminHandler) readAdminSecuritySettings(w http.ResponseWriter, r *http.Request) (map[string]string, bool) {
	recorder := httptest.NewRecorder()
	request := r.Clone(r.Context())
	request.Method = http.MethodGet
	h.AdminSecuritySettingsAPI(recorder, request)
	if recorder.Code != http.StatusOK {
		http.Error(w, i18n.Tr(r, "admin_config.security_save_failed"), http.StatusInternalServerError)
		return nil, false
	}
	var envelope struct {
		OK   bool           `json:"ok"`
		Data map[string]any `json:"data"`
	}
	if json.Unmarshal(recorder.Body.Bytes(), &envelope) != nil || !envelope.OK || envelope.Data == nil {
		http.Error(w, i18n.Tr(r, "admin_config.security_save_failed"), http.StatusInternalServerError)
		return nil, false
	}
	settings, ok := envelope.Data["settings"]
	if !ok {
		http.Error(w, i18n.Tr(r, "admin_config.security_save_failed"), http.StatusInternalServerError)
		return nil, false
	}
	flat := make(map[string]json.RawMessage)
	if err := flattenSecuritySettings(settings, "", flat); err != nil {
		http.Error(w, i18n.Tr(r, "admin_config.security_save_failed"), http.StatusInternalServerError)
		return nil, false
	}
	values := make(map[string]string, len(flat))
	for key, raw := range flat {
		var value any
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if err := decoder.Decode(&value); err != nil {
			http.Error(w, i18n.Tr(r, "admin_config.security_save_failed"), http.StatusInternalServerError)
			return nil, false
		}
		values[key] = fmt.Sprint(value)
	}
	return values, true
}

func (h *AdminHandler) saveAdminSecuritySettingsPage(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "admin_config.invalid_settings"), http.StatusBadRequest)
		return
	}
	updates := make(map[string]json.RawMessage, len(adminSecuritySettingFields))
	for _, field := range adminSecuritySettingFields {
		value := strings.TrimSpace(r.FormValue(field.key))
		switch field.kind {
		case "number":
			n, err := strconv.Atoi(value)
			minimum, _ := strconv.Atoi(field.min)
			if err != nil || n < minimum {
				http.Error(w, field.key+": "+i18n.Tr(r, "admin_config.attempt_limits_positive"), http.StatusUnprocessableEntity)
				return
			}
			updates[field.key], _ = json.Marshal(n)
		case "bool":
			b, err := config.ParseBool(value, false)
			if err != nil {
				http.Error(w, i18n.Tr(r, "admin_config.boolean_settings_invalid"), http.StatusUnprocessableEntity)
				return
			}
			updates[field.key], _ = json.Marshal(b)
		case "text":
			updates[field.key], _ = json.Marshal(value)
		default:
			updates[field.key], _ = json.Marshal(value)
		}
	}
	nested := make(map[string]any, len(updates))
	for key, value := range updates {
		var decoded any
		if err := json.Unmarshal(value, &decoded); err != nil {
			http.Error(w, i18n.Tr(r, "admin_config.invalid_settings"), http.StatusBadRequest)
			return
		}
		nested[key] = decoded
	}
	body, err := json.Marshal(nestSecuritySettings(nested))
	if err != nil {
		http.Error(w, i18n.Tr(r, "admin_config.invalid_settings"), http.StatusBadRequest)
		return
	}
	recorder := httptest.NewRecorder()
	request := r.Clone(r.Context())
	request.Method = http.MethodPatch
	request.Body = io.NopCloser(bytes.NewReader(body))
	h.AdminSecuritySettingsAPI(recorder, request)
	if recorder.Code != http.StatusOK {
		values, ok := h.readAdminSecuritySettings(w, r)
		if !ok {
			return
		}
		h.renderAdminSecuritySettingsPage(w, r, values, "", i18n.Tr(r, "admin_config.security_save_failed"))
		return
	}
	http.Redirect(w, r, h.basePath()+"/security/settings?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) renderAdminSecuritySettingsPage(w http.ResponseWriter, r *http.Request, values map[string]string, flash, failure string) {
	lang := i18n.LangFromContext(r.Context())
	var content strings.Builder
	content.WriteString(`<h1 class="page-title">` + template.HTMLEscapeString(i18n.T(lang, "pages.security_settings")) + `</h1>`)
	if flash != "" {
		content.WriteString(`<p role="status">` + template.HTMLEscapeString(flash) + `</p>`)
	}
	if failure != "" {
		content.WriteString(`<p role="alert">` + template.HTMLEscapeString(failure) + `</p>`)
	}
	content.WriteString(`<form method="post" action="` + template.HTMLEscapeString(h.basePath()+"/security/settings") + `"><input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(csrfTokenFromRequest(r)) + `"><fieldset><legend>` + template.HTMLEscapeString(i18n.T(lang, "admin.security.title")) + `</legend>`)
	for _, field := range adminSecuritySettingFields {
		if field.key == "security.ip_block.enabled" {
			content.WriteString(`</fieldset><fieldset id="ip-block-settings"><legend>` + template.HTMLEscapeString(i18n.T(lang, "admin.security.ip_blocking")) + `</legend>`)
		}
		label := template.HTMLEscapeString(i18n.T(lang, field.label))
		value := template.HTMLEscapeString(values[field.key])
		id := template.HTMLEscapeString(strings.ReplaceAll(field.key, ".", "-"))
		if field.kind == "bool" {
			content.WriteString(`<label for="` + id + `">` + label + `</label><select id="` + id + `" name="` + template.HTMLEscapeString(field.key) + `"><option value="true"` + selected(values[field.key] == "true") + `>` + template.HTMLEscapeString(i18n.T(lang, "common.enabled")) + `</option><option value="false"` + selected(values[field.key] != "true") + `>` + template.HTMLEscapeString(i18n.T(lang, "common.disabled")) + `</option></select>`)
		} else {
			content.WriteString(`<label for="` + id + `">` + label + `</label><input class="input" id="` + id + `" name="` + template.HTMLEscapeString(field.key) + `" type="` + field.kind + `" value="` + value + `"`)
			showSeconds := field.kind == "number" && (strings.HasSuffix(field.key, ".window") || strings.HasSuffix(field.key, ".duration") || strings.HasSuffix(field.key, "max_age_seconds"))
			if field.min != "" {
				content.WriteString(` min="` + field.min + `"`)
			}
			if showSeconds {
				content.WriteString(` step="1" inputmode="numeric" aria-describedby="` + id + `-unit"`)
			}
			content.WriteString(` required>`)
			if showSeconds {
				content.WriteString(`<small id="` + id + `-unit">` + template.HTMLEscapeString(i18n.T(lang, "admin.security.duration_seconds")) + `</small>`)
			}
		}
	}
	content.WriteString(`</fieldset><button class="btn btn-primary" type="submit">` + template.HTMLEscapeString(i18n.Tr(r, "common.save")) + `</button></form>`)
	h.adminLayout(w, r, i18n.Tr(r, "pages.security_settings"), "/security/settings", template.HTML(content.String()), "", "")
}
