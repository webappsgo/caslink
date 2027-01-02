package handler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/webappsgo/caslink/src/common/i18n"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
)

type authPageField struct{ key, label, kind, min, max string }

var authPageFields = []authPageField{
	{"session.admin.idle_timeout", "auth.session_timeout", "number", "1", "2147483647"},
	{"session.user.idle_timeout", "auth.session_timeout", "number", "1", "2147483647"},
	{"session.extend_on_activity", "auth.extend_on_activity", "bool", "", ""},
	{"security.mfa.enabled", "admin.security.require_mfa", "bool", "", ""},
	{"security.password.min_length", "admin.security.min_password_length", "number", "8", "128"},
	{"security.password.require_uppercase", "admin.security.require_uppercase", "bool", "", ""},
	{"security.password.require_lowercase", "admin_config.ui.require_lowercase", "bool", "", ""},
	{"security.password.require_number", "admin.security.require_number", "bool", "", ""},
	{"security.password.require_special", "admin.security.require_special", "bool", "", ""},
	{"security.password.max_age_days", "admin.security.password_max_age_days", "number", "0", "3650"},
	{"security.password.history_count", "admin.security.password_history_count", "number", "0", "100"},
	{"auth.oidc.enabled", "admin.nav.oidc_providers", "bool", "", ""},
	{"auth.ldap.enabled", "admin.nav.ldap_providers", "bool", "", ""},
	{"auth.saml.enabled", "admin.nav.saml_providers", "bool", "", ""},
}

func (h *AdminHandler) AdminAuthSettingsPage(w http.ResponseWriter, r *http.Request) {
	if h.getAdminFromSession(r) == nil {
		http.Redirect(w, r, h.basePath(), http.StatusSeeOther)
		return
	}
	switch r.Method {
	case http.MethodGet:
		values, ok := h.readAdminAuthPageValues(w, r)
		if !ok {
			return
		}
		flash := ""
		if r.URL.Query().Get("saved") == "1" {
			flash = i18n.Tr(r, "admin_config.ui.settings_saved")
		}
		h.renderAdminAuthPage(w, r, values, flash, "")
	case http.MethodPost:
		h.saveAdminAuthPage(w, r)
	default:
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (h *AdminHandler) readAdminAuthPageValues(w http.ResponseWriter, r *http.Request) (map[string]string, bool) {
	rec := httptest.NewRecorder()
	req := r.Clone(r.Context())
	req.Method = http.MethodGet
	h.AdminAuthSettingsAPI(rec, req)
	if rec.Code != http.StatusOK {
		http.Error(w, i18n.Tr(r, "admin_config.security_save_failed"), 500)
		return nil, false
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Settings any `json:"settings"`
		} `json:"data"`
	}
	if json.Unmarshal(rec.Body.Bytes(), &envelope) != nil || !envelope.OK || envelope.Data.Settings == nil {
		http.Error(w, i18n.Tr(r, "admin_config.security_save_failed"), 500)
		return nil, false
	}
	flat := make(map[string]json.RawMessage)
	if flattenSecuritySettings(envelope.Data.Settings, "", flat) != nil {
		http.Error(w, i18n.Tr(r, "admin_config.security_save_failed"), 500)
		return nil, false
	}
	values := make(map[string]string, len(flat))
	for key, raw := range flat {
		var value any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if dec.Decode(&value) == nil {
			if list, ok := value.([]any); ok {
				parts := make([]string, 0, len(list))
				for _, item := range list {
					if summary, ok := item.(map[string]any); ok {
						name := fmt.Sprint(summary["display_name"])
						if name == "" || name == "<nil>" {
							name = fmt.Sprint(summary["name"])
						}
						parts = append(parts, name)
					} else {
						parts = append(parts, fmt.Sprint(item))
					}
				}
				values[key] = strings.Join(parts, ",")
			} else {
				values[key] = fmt.Sprint(value)
			}
		}
	}
	return values, true
}

func (h *AdminHandler) saveAdminAuthPage(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if r.ParseForm() != nil {
		http.Error(w, i18n.Tr(r, "admin_config.invalid_form"), http.StatusBadRequest)
		return
	}
	updates := make(map[string]any, len(authPageFields)+1)
	for _, field := range authPageFields {
		value := strings.TrimSpace(r.FormValue(field.key))
		if field.kind == "bool" {
			formValues := r.Form[field.key]
			if len(formValues) == 1 && formValues[0] == "0" {
				updates[field.key] = false
				continue
			}
			if len(formValues) == 2 && formValues[0] == "0" && formValues[1] == "1" {
				updates[field.key] = true
				continue
			}
			h.renderAdminAuthPageWithStatus(w, r, http.StatusUnprocessableEntity, authPostedValues(r), "", i18n.Tr(r, "admin_config.boolean_settings_invalid"))
			return
		}
		n, err := strconv.ParseInt(value, 10, 32)
		min, _ := strconv.ParseInt(field.min, 10, 32)
		max, _ := strconv.ParseInt(field.max, 10, 32)
		if err != nil || n < min || n > max {
			h.renderAdminAuthPageWithStatus(w, r, http.StatusUnprocessableEntity, authPostedValues(r), "", i18n.Tr(r, "admin_config.invalid_settings"))
			return
		}
		updates[field.key] = n
	}
	methods := r.Form["security.mfa.methods"]
	if len(methods) == 0 {
		h.renderAdminAuthPageWithStatus(w, r, http.StatusUnprocessableEntity, authPostedValues(r), "", i18n.Tr(r, "admin_config.invalid_settings"))
		return
	}
	for _, method := range methods {
		if method != "totp" && method != "passkey" {
			h.renderAdminAuthPageWithStatus(w, r, http.StatusUnprocessableEntity, authPostedValues(r), "", i18n.Tr(r, "admin_config.invalid_settings"))
			return
		}
	}
	updates["security.mfa.methods"] = methods
	body, err := json.Marshal(nestSecuritySettings(updates))
	if err != nil {
		http.Error(w, i18n.Tr(r, "admin_config.invalid_settings"), 400)
		return
	}
	rec := httptest.NewRecorder()
	req := r.Clone(r.Context())
	req.Method = http.MethodPatch
	req.Body = io.NopCloser(bytes.NewReader(body))
	h.AdminAuthSettingsAPI(rec, req)
	if rec.Code != http.StatusOK {
		var apiError struct {
			Error string `json:"error"`
		}
		if rec.Code == http.StatusConflict && json.Unmarshal(rec.Body.Bytes(), &apiError) == nil && apiError.Error == "OWN_2FA_REQUIRED" {
			admin := h.getAdminFromSession(r)
			if admin != nil {
				securityPath := h.basePath() + "/" + url.PathEscape(admin.Username) + "/profile/security"
				h.renderAdminAuthPageWithFailureLinkStatus(w, r, http.StatusConflict, authPostedValues(r), "", i18n.Tr(r, "admin.security.mfa_enrollment_instructions"), securityPath)
				return
			}
		}
		h.renderAdminAuthPageWithStatus(w, r, rec.Code, authPostedValues(r), "", i18n.Tr(r, "admin_config.security_save_failed"))
		return
	}
	http.Redirect(w, r, h.basePath()+"/security/auth?saved=1", http.StatusSeeOther)
}

func authPostedValues(r *http.Request) map[string]string {
	values := make(map[string]string)
	for _, field := range authPageFields {
		values[field.key] = r.FormValue(field.key)
	}
	values["security.mfa.methods"] = strings.Join(r.Form["security.mfa.methods"], ",")
	return values
}

func (h *AdminHandler) renderAdminAuthPage(w http.ResponseWriter, r *http.Request, values map[string]string, flash, failure string) {
	h.renderAdminAuthPageWithFailureLink(w, r, values, flash, failure, "")
}

func (h *AdminHandler) renderAdminAuthPageWithFailureLink(w http.ResponseWriter, r *http.Request, values map[string]string, flash, failure, failureLink string) {
	h.renderAdminAuthPageWithFailureLinkStatus(w, r, http.StatusOK, values, flash, failure, failureLink)
}

func (h *AdminHandler) renderAdminAuthPageWithStatus(w http.ResponseWriter, r *http.Request, status int, values map[string]string, flash, failure string) {
	h.renderAdminAuthPageWithFailureLinkStatus(w, r, status, values, flash, failure, "")
}

func (h *AdminHandler) renderAdminAuthPageWithFailureLinkStatus(w http.ResponseWriter, r *http.Request, status int, values map[string]string, flash, failure, failureLink string) {
	lang := i18n.LangFromContext(r.Context())
	var b strings.Builder
	b.WriteString(`<h1 class="page-title">` + template.HTMLEscapeString(i18n.T(lang, "admin.nav.authentication")) + `</h1>`)
	if failure != "" {
		b.WriteString(`<p role="alert">` + template.HTMLEscapeString(failure))
		if failureLink != "" {
			b.WriteString(` <a href="` + template.HTMLEscapeString(failureLink) + `">` + template.HTMLEscapeString(i18n.Tr(r, "admin.security.title")) + `</a>`)
		}
		b.WriteString(`</p>`)
	}
	b.WriteString(`<form method="post" action="` + template.HTMLEscapeString(h.basePath()+"/security/auth") + `"><input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(csrfTokenFromRequest(r)) + `">`)
	section := func(id, title string) {
		b.WriteString(`<fieldset class="section-card" aria-labelledby="` + id + `"><legend id="` + id + `">` + template.HTMLEscapeString(i18n.T(lang, title)) + `</legend>`)
	}
	section("auth-session-title", "auth.session_timeout")
	for _, f := range authPageFields[:3] {
		writeAuthPageField(&b, lang, f, values)
	}
	b.WriteString(`</fieldset>`)
	section("auth-password-title", "admin.security.title")
	for _, f := range authPageFields[4:11] {
		writeAuthPageField(&b, lang, f, values)
	}
	b.WriteString(`</fieldset>`)
	section("auth-mfa-title", "admin.security.require_mfa")
	writeAuthPageField(&b, lang, authPageFields[3], values)
	b.WriteString(`<fieldset><legend>` + template.HTMLEscapeString(i18n.T(lang, "admin.security.allowed_mfa_methods")) + `</legend>`)
	for _, m := range []struct{ value, label string }{{"totp", "admin.security.mfa_method_totp"}, {"passkey", "admin.security.mfa_method_passkey"}} {
		id := "auth-method-" + m.value
		checked := ""
		if strings.Contains(","+values["security.mfa.methods"]+",", ","+m.value+",") || values["security.mfa.methods"] == "" {
			checked = ` checked`
		}
		b.WriteString(`<label for="` + id + `"><input id="` + id + `" type="checkbox" name="security.mfa.methods" value="` + m.value + `"` + checked + `>` + template.HTMLEscapeString(i18n.T(lang, m.label)) + `</label>`)
	}
	b.WriteString(`</fieldset></fieldset>`)
	section("auth-providers-title", "admin.nav.authentication")
	for i, p := range []struct{ name, label string }{{"oidc", "admin.nav.oidc_providers"}, {"ldap", "admin.nav.ldap_providers"}, {"saml", "admin.nav.saml_providers"}} {
		writeAuthPageField(&b, lang, authPageFields[11+i], values)
		b.WriteString(`<h3><a href="` + template.HTMLEscapeString(h.basePath()+"/security/auth/"+p.name) + `">` + template.HTMLEscapeString(i18n.T(lang, p.label)) + `</a></h3><ul>`)
		found := false
		for _, name := range strings.Split(values["auth."+p.name+".providers"], ",") {
			if name == "" {
				continue
			}
			found = true
			b.WriteString(`<li>` + template.HTMLEscapeString(name) + `</li>`)
		}
		if !found {
			b.WriteString(`<li>` + template.HTMLEscapeString(i18n.T(lang, "admin_auth_providers.none_configured")) + `</li>`)
		}
		b.WriteString(`</ul>`)
	}
	b.WriteString(`</fieldset><button class="btn btn-primary" type="submit">` + template.HTMLEscapeString(i18n.Tr(r, "common.save")) + `</button></form>`)
	h.adminLayout(&adminAuthStatusResponseWriter{ResponseWriter: w, status: status}, r, i18n.Tr(r, "admin.nav.authentication"), "/security", template.HTML(b.String()), flash, "")
}

type adminAuthStatusResponseWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (w *adminAuthStatusResponseWriter) WriteHeader(int) {
	if w.wrote {
		return
	}
	w.wrote = true
	w.ResponseWriter.WriteHeader(w.status)
}

func (w *adminAuthStatusResponseWriter) Write(body []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(w.status)
	}
	return w.ResponseWriter.Write(body)
}

func writeAuthPageField(b *strings.Builder, lang string, f authPageField, values map[string]string) {
	id := strings.ReplaceAll(f.key, ".", "-")
	label := template.HTMLEscapeString(i18n.T(lang, f.label))
	name := template.HTMLEscapeString(f.key)
	if f.kind == "bool" {
		checked := ""
		if values[f.key] == "true" {
			checked = ` checked`
		}
		b.WriteString(`<input type="hidden" name="` + name + `" value="0"><label for="` + id + `"><input id="` + id + `" name="` + name + `" type="checkbox" value="1"` + checked + `> ` + label + `</label>`)
		return
	}
	b.WriteString(`<label for="` + id + `">` + label + `</label><input class="input" id="` + id + `" name="` + name + `" type="number" min="` + f.min + `" max="` + f.max + `" step="1" inputmode="numeric" value="` + template.HTMLEscapeString(values[f.key]) + `" required`)
	if strings.HasPrefix(f.key, "session.") {
		b.WriteString(` aria-describedby="` + id + `-unit"`)
	}
	b.WriteString(`>`)
	if strings.HasPrefix(f.key, "session.") {
		b.WriteString(`<small id="` + id + `-unit">` + template.HTMLEscapeString(i18n.T(lang, "admin.security.duration_seconds")) + `</small>`)
	}
}
