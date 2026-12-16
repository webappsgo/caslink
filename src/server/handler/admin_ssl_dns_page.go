package handler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/ssl"
)

func adminSSLProviderOptions(r *http.Request, selected string) string {
	var options strings.Builder
	options.WriteString(`<option value="">`)
	options.WriteString(template.HTMLEscapeString(i18n.Tr(r, "admin.ssl.dns_provider")))
	options.WriteString(`</option>`)
	for _, provider := range ssl.DNSProviderCodes() {
		options.WriteString(`<option value="`)
		options.WriteString(template.HTMLEscapeString(provider))
		options.WriteString(`"`)
		if provider == selected {
			options.WriteString(` selected`)
		}
		options.WriteString(`>`)
		options.WriteString(template.HTMLEscapeString(provider))
		options.WriteString(`</option>`)
	}
	return options.String()
}

func (h *AdminHandler) adminSSLDNSCredentialForm(r *http.Request) string {
	tr := func(key string) string {
		return template.HTMLEscapeString(i18n.Tr(r, key))
	}
	provider := h.cfg.Server.SSL.LetsEncrypt.DNSProvider
	if provider == "" {
		return `<section class="section-card" id="dns-credentials"><h2>` + tr("admin.ssl.dns_credentials_title") + `</h2><p>` + tr("admin.ssl.dns_provider_required") + `</p></section>`
	}
	status, err := h.dnsCredentialStatus(r.Context())
	if err != nil {
		return `<section class="section-card" id="dns-credentials"><h2>` + tr("admin.ssl.dns_credentials_title") + `</h2><p>` + tr("admin.ssl.dns_status_unavailable") + `</p></section>`
	}
	var fields strings.Builder
	for _, variable := range status.Variables {
		fields.WriteString(`<div class="form-group"><input type="hidden" name="credential_name" value="`)
		fields.WriteString(template.HTMLEscapeString(variable.Name))
		fields.WriteString(`"><label>`)
		fields.WriteString(template.HTMLEscapeString(variable.Name))
		if variable.Set {
			fields.WriteString(` (` + tr("admin.ssl.credential_configured") + `)`)
		} else {
			fields.WriteString(` (` + tr("admin.ssl.credential_not_configured") + `)`)
		}
		fields.WriteString(`</label><input class="input" type="password" name="credential_value" autocomplete="new-password" value="" placeholder="` + tr("admin.ssl.credential_keep_current") + `"></div>`)
	}
	for range 8 {
		fields.WriteString(`<div class="form-group"><label>` + tr("admin.ssl.credential_variable_additional") + `</label><input class="input" type="text" name="credential_name" autocomplete="off" placeholder="` + tr("admin.ssl.credential_variable_placeholder") + `"><input class="input" type="password" name="credential_value" autocomplete="new-password" value="" placeholder="` + tr("admin.ssl.credential_value_placeholder") + `"></div>`)
	}
	validated := tr("admin.ssl.validation_pending")
	if status.ValidatedAt != nil {
		if value, parseErr := time.Parse(time.RFC3339Nano, *status.ValidatedAt); parseErr == nil {
			validated = template.HTMLEscapeString(i18n.Trf(r, "admin.ssl.validation_last_validated", "datetime", requestTimestamp(r, value)))
		} else {
			validated = tr("admin.ssl.validation_timestamp_unavailable")
		}
	}
	warningMarkup := ""
	warnings := r.URL.Query()["warning"]
	if len(warnings) > 0 {
		for i, warning := range warnings {
			if !dnsCredentialNamePattern.MatchString(warning) {
				warnings[i] = ""
			}
		}
		warnings = compactStrings(warnings)
		if len(warnings) > 0 {
			warningMarkup = `<p class="form-error">` + tr("admin.ssl.lego_missing_variables") + ` ` + template.HTMLEscapeString(strings.Join(warnings, ", ")) + `</p>`
		}
	}
	docsURL := "https://go-acme.github.io/lego/dns/" + url.PathEscape(provider) + "/"
	return fmt.Sprintf(`<section class="section-card" id="dns-credentials"><h2>%s</h2><p>%s <code>%s</code>. <a href="%s">%s</a>. %s %s</p><p>%s</p>
%s
<form method="post" action="%s/ssl/dns-credentials"><input type="hidden" name="csrf_token" value="%s"><div class="form-grid">%s</div>
<label><input type="checkbox" name="clear" value="true"> %s</label>
<div class="form-group"><label for="dns-current-password">%s</label><input class="input" id="dns-current-password" type="password" name="current_password" autocomplete="current-password" required></div>
	<button class="btn btn-primary" type="submit">%s</button></form></section>`,
		tr("admin.ssl.dns_credentials_title"), tr("admin.ssl.provider_label"), template.HTMLEscapeString(provider),
		template.HTMLEscapeString(docsURL), tr("admin.ssl.provider_documentation"), tr("admin.ssl.credentials_write_only"),
		tr("admin.ssl.credentials_blank_keep"), validated, warningMarkup, h.basePath(),
		template.HTMLEscapeString(csrfTokenFromRequest(r)), fields.String(), tr("admin.ssl.clear_credentials"),
		tr("admin.ssl.current_admin_password"), tr("admin.ssl.save_credentials"))
}

func (h *AdminHandler) ConfigSSLDNSCredentialsSave(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.ssl.title"), "/ssl", "", "", i18n.Tr(r, "admin.ssl.invalid_credentials_form"))
		return
	}
	names := r.PostForm["credential_name"]
	values := r.PostForm["credential_value"]
	if len(names) != len(values) {
		h.adminLayout(w, r, i18n.Tr(r, "admin.ssl.title"), "/ssl", "", "", i18n.Tr(r, "admin.ssl.invalid_credentials_form"))
		return
	}
	credentials := make(map[string]*string)
	for i, name := range names {
		name = strings.TrimSpace(name)
		value := values[i]
		if name == "" || value == "" {
			continue
		}
		if _, exists := credentials[name]; exists {
			h.adminLayout(w, r, i18n.Tr(r, "admin.ssl.title"), "/ssl", "", "", i18n.Tr(r, "admin.ssl.duplicate_credential_variable"))
			return
		}
		copy := value
		credentials[name] = &copy
	}
	body, err := json.Marshal(map[string]any{
		"credentials":      credentials,
		"clear":            r.FormValue("clear") == "true",
		"current_password": r.FormValue("current_password"),
	})
	if err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.ssl.title"), "/ssl", "", "", i18n.Tr(r, "admin.ssl.invalid_credentials_form"))
		return
	}
	apiRequest := r.Clone(r.Context())
	apiRequest.Method = http.MethodPatch
	apiRequest.Body = io.NopCloser(bytes.NewReader(body))
	apiRequest.ContentLength = int64(len(body))
	apiRequest.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APIAdminSSLDNSCredentials(response, apiRequest)
	if response.Code != http.StatusOK {
		h.adminLayout(w, r, i18n.Tr(r, "admin.ssl.title"), "/ssl", "", "", i18n.Tr(r, "admin.ssl.save_credentials_failed"))
		return
	}
	var result struct {
		Data struct {
			Warnings []string `json:"warnings"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.ssl.title"), "/ssl", "", "", i18n.Tr(r, "admin.ssl.credential_status_unreadable"))
		return
	}
	query := url.Values{"saved": {"credentials"}}
	for _, warning := range result.Data.Warnings {
		if dnsCredentialNamePattern.MatchString(warning) {
			query.Add("warning", warning)
		}
	}
	http.Redirect(w, r, h.basePath()+"/ssl?"+query.Encode(), http.StatusSeeOther)
}

func compactStrings(values []string) []string {
	result := values[:0]
	for _, value := range values {
		if value != "" {
			result = append(result, value)
		}
	}
	return result
}
