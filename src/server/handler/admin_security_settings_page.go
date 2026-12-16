package handler

import (
	"bytes"
	"encoding/json"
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
	{key: "security.account_lockout.soft_lock_attempts", label: "admin.security.soft_lock_attempts", kind: "number", min: "1"},
	{key: "security.account_lockout.soft_lock_window", label: "admin_config.ui.soft_lock_window", kind: "text"},
	{key: "security.account_lockout.soft_lock_duration", label: "admin_config.ui.soft_lock_duration", kind: "text"},
	{key: "security.account_lockout.hard_lock_attempts", label: "admin.security.hard_lock_attempts", kind: "number", min: "1"},
	{key: "security.account_lockout.hard_lock_window", label: "admin_config.ui.hard_lock_window", kind: "text"},
	{key: "security.account_lockout.hard_lock_duration", label: "admin_config.ui.hard_lock_duration", kind: "text"},
	{key: "security.account_lockout.permanent_lock_attempts", label: "admin_config.ui.permanent_lock_attempts", kind: "number", min: "1"},
	{key: "security.account_lockout.permanent_lock_window", label: "admin_config.ui.permanent_lock_window", kind: "text"},
	{key: "security.ip_block.enabled", label: "admin.security.enable_ip_blocking", kind: "bool"},
	{key: "security.ip_block.escalation", label: "admin.security.escalating_durations", kind: "bool"},
	{key: "security.ip_block.first_duration", label: "admin.security.first_block_duration", kind: "text"},
	{key: "security.ip_block.max_duration", label: "admin_config.ui.maximum_block_duration", kind: "text"},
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
		OK   bool              `json:"ok"`
		Data map[string]string `json:"data"`
	}
	if json.Unmarshal(recorder.Body.Bytes(), &envelope) != nil || !envelope.OK || envelope.Data == nil {
		http.Error(w, i18n.Tr(r, "admin_config.security_save_failed"), http.StatusInternalServerError)
		return nil, false
	}
	return envelope.Data, true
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
			if err != nil {
				http.Error(w, i18n.Tr(r, "admin_config.attempt_limits_positive"), http.StatusUnprocessableEntity)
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
		default:
			updates[field.key], _ = json.Marshal(value)
		}
	}
	body, err := json.Marshal(updates)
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
	content.WriteString(`<form method="post" action="` + template.HTMLEscapeString(h.basePath()+"/security/settings") + `"><input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(csrfTokenFromRequest(r)) + `"><fieldset><legend>` + template.HTMLEscapeString(i18n.T(lang, "admin.security.account_lockout")) + `</legend>`)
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
			if field.min != "" {
				content.WriteString(` min="` + field.min + `"`)
			}
			content.WriteString(` required>`)
		}
	}
	content.WriteString(`</fieldset><button class="btn btn-primary" type="submit">` + template.HTMLEscapeString(i18n.Tr(r, "common.save")) + `</button></form>`)
	h.adminLayout(w, r, i18n.Tr(r, "pages.security_settings"), "/security/settings", template.HTML(content.String()), "", "")
}
