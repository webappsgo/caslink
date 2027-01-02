package handler

import (
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"strings"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/validate"
)

type adminContactPageSettings struct {
	Enabled        bool   `json:"enabled"`
	RecipientEmail string `json:"recipient_email"`
	Captcha        string `json:"captcha"`
	CaptchaSiteKey string `json:"captcha_site_key"`
	SuccessMessage string `json:"success_message"`
}

func (h *AdminHandler) currentContactPageSettings() adminContactPageSettings {
	return adminContactPageSettings{
		Enabled:        h.cfg.Server.Pages.Contact.Enabled,
		RecipientEmail: h.cfg.Server.Contact.General.Email,
		Captcha:        h.cfg.Server.Pages.Contact.Captcha,
		CaptchaSiteKey: h.cfg.Server.Pages.Contact.CaptchaSiteKey,
		SuccessMessage: h.cfg.Server.Pages.Contact.SuccessMessage,
	}
}

func (h *AdminHandler) AdminContactPage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	settings := h.currentContactPageSettings()
	base := h.basePath() + "/pages/contact"
	content := fmt.Sprintf(`<h1 class="page-title">%s</h1>
<form method="post" action="%s">
<input type="hidden" name="csrf_token" value="%s">
<input type="hidden" name="enabled" value="false">
<label><input type="checkbox" name="enabled" value="true"%s> %s</label>
<label for="recipient_email">%s</label><input id="recipient_email" name="recipient_email" type="email" maxlength="254" value="%s">
<label for="captcha">%s</label><select id="captcha" name="captcha">%s</select>
<label for="captcha_site_key">%s</label><input id="captcha_site_key" name="captcha_site_key" type="text" maxlength="512" value="%s">
<label for="success_message">%s</label><textarea id="success_message" name="success_message" maxlength="1000" rows="4">%s</textarea>
<button class="btn btn-primary" type="submit" name="action" value="save">%s</button>
<button class="btn btn-outline" type="submit" name="action" value="test">%s</button>
</form>`,
		template.HTMLEscapeString(i18n.T(lang, "admin.operator_pages.contact")),
		template.HTMLEscapeString(base),
		template.HTMLEscapeString(csrfTokenFromRequest(r)),
		selectedIf(settings.Enabled),
		template.HTMLEscapeString(i18n.T(lang, "admin.operator_pages.enable_contact")),
		template.HTMLEscapeString(i18n.T(lang, "admin.operator_pages.recipient_email")),
		template.HTMLEscapeString(settings.RecipientEmail),
		template.HTMLEscapeString(i18n.T(lang, "admin.operator_pages.captcha")),
		contactCaptchaOptions(lang, settings.Captcha),
		template.HTMLEscapeString(i18n.T(lang, "admin.operator_pages.captcha_site_key")),
		template.HTMLEscapeString(settings.CaptchaSiteKey),
		template.HTMLEscapeString(i18n.T(lang, "admin.operator_pages.success_message")),
		template.HTMLEscapeString(settings.SuccessMessage),
		template.HTMLEscapeString(i18n.T(lang, "common.save")),
		template.HTMLEscapeString(i18n.T(lang, "admin.operator_pages.test_form")),
	)
	flash := ""
	if r.URL.Query().Get("saved") == "1" {
		flash = i18n.T(lang, "admin.operator_pages.saved")
	}
	h.adminLayout(w, r, i18n.T(lang, "admin.operator_pages.contact"), "/pages/contact", template.HTML(content), flash, "")
}

func (h *AdminHandler) AdminContactPageSave(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		h.adminLayout(w, r, i18n.T(lang, "admin.operator_pages.contact"), "/pages/contact", "", "", i18n.T(lang, "admin.i2p.invalid_form"))
		return
	}
	enabled := false
	for _, value := range r.Form["enabled"] {
		if value == "true" {
			enabled = true
		}
	}
	settings := adminContactPageSettings{
		Enabled:        enabled,
		RecipientEmail: strings.TrimSpace(r.FormValue("recipient_email")),
		Captcha:        strings.TrimSpace(r.FormValue("captcha")),
		CaptchaSiteKey: strings.TrimSpace(r.FormValue("captcha_site_key")),
		SuccessMessage: strings.TrimSpace(r.FormValue("success_message")),
	}
	if r.FormValue("action") == "test" {
		if err := h.testContactPageDelivery(settings); err != nil {
			h.adminLayout(w, r, i18n.T(lang, "admin.operator_pages.contact"), "/pages/contact", "", "", i18n.T(lang, "admin.operator_pages.test_failed"))
			return
		}
		h.adminLayout(w, r, i18n.T(lang, "admin.operator_pages.contact"), "/pages/contact", "", i18n.T(lang, "admin.operator_pages.test_sent"), "")
		return
	}
	if err := validateContactPageSettings(settings); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		h.adminLayout(w, r, i18n.T(lang, "admin.operator_pages.contact"), "/pages/contact", "", "", i18n.T(lang, "admin.operator_pages.invalid_contact"))
		return
	}
	if err := h.saveContactPageSettings(settings); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		h.adminLayout(w, r, i18n.T(lang, "admin.operator_pages.contact"), "/pages/contact", "", "", i18n.T(lang, "admin.operator_pages.save_failed"))
		return
	}
	h.recordAudit(r, nil, "admin.pages.contact_updated", "server.pages.contact", "")
	http.Redirect(w, r, h.basePath()+"/pages/contact?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) APIAdminContactPage(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		jsonAdminOK(w, h.currentContactPageSettings())
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var settings adminContactPageSettings
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&settings); err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Invalid contact page settings.")
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Invalid contact page settings.")
		return
	}
	if err := validateContactPageSettings(settings); err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTINGS", err.Error())
		return
	}
	if err := h.saveContactPageSettings(settings); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to save contact page settings.")
		return
	}
	h.recordAudit(r, nil, "admin.pages.contact_updated", "server.pages.contact", "")
	jsonAdminOK(w, map[string]bool{"saved": true})
}

func validateContactPageSettings(settings adminContactPageSettings) error {
	if settings.Captcha != "simple" && settings.Captcha != "recaptcha" && settings.Captcha != "hcaptcha" {
		return fmt.Errorf("captcha must be simple, recaptcha, or hcaptcha")
	}
	if len(settings.RecipientEmail) > 254 || (settings.RecipientEmail != "" && validate.ValidateEmail(settings.RecipientEmail) != nil) {
		return fmt.Errorf("recipient email is invalid")
	}
	if len(settings.CaptchaSiteKey) > 512 || len(settings.SuccessMessage) > 1000 {
		return fmt.Errorf("contact page setting exceeds its size limit")
	}
	return nil
}

func (h *AdminHandler) saveContactPageSettings(settings adminContactPageSettings) error {
	if err := config.SetConfigValues(h.configDir, map[string]any{
		"page.contact.enabled":          settings.Enabled,
		"page.contact.captcha.provider": settings.Captcha,
		"page.contact.captcha.site_key": settings.CaptchaSiteKey,
		"page.contact.success_message":  settings.SuccessMessage,
		"contact.general.email":         settings.RecipientEmail,
	}); err != nil {
		return err
	}
	page := h.cfg.Server.Pages.Contact
	page.Enabled, page.Captcha = settings.Enabled, settings.Captcha
	page.CaptchaSettings.Provider = settings.Captcha
	page.CaptchaSiteKey, page.SuccessMessage = settings.CaptchaSiteKey, settings.SuccessMessage
	page.CaptchaSettings.SiteKey = settings.CaptchaSiteKey
	h.cfg.Server.Pages.Contact = page
	h.cfg.Server.Contact.General.Email = settings.RecipientEmail
	return nil
}

func (h *AdminHandler) testContactPageDelivery(settings adminContactPageSettings) error {
	if err := validateContactPageSettings(settings); err != nil {
		return err
	}
	recipient := settings.RecipientEmail
	if recipient == "" {
		recipient = h.cfg.Server.Contact.Admin.Email
	}
	if recipient == "" || h.emailService == nil {
		return fmt.Errorf("test email delivery is not configured")
	}
	return h.emailService.SendContactReport(recipient, "", "Caslink contact form test", "This is a test message sent from the Caslink contact page settings.")
}

func contactCaptchaOptions(lang, selected string) string {
	var result strings.Builder
	for _, option := range []struct{ Value, Label string }{
		{"simple", i18n.T(lang, "admin.operator_pages.simple_challenge")},
		{"recaptcha", "reCAPTCHA"},
		{"hcaptcha", "hCaptcha"},
	} {
		selectedAttr := ""
		if option.Value == selected {
			selectedAttr = " selected"
		}
		fmt.Fprintf(&result, `<option value="%s"%s>%s</option>`, option.Value, selectedAttr, option.Label)
	}
	return result.String()
}
