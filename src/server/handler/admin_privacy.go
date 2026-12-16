package handler

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"strings"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
)

func (h *AdminHandler) AdminPrivacy(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	t := func(key string) string {
		return template.HTMLEscapeString(i18n.T(lang, "admin.privacy_editor."+key))
	}
	privacy := h.cfg.Server.Privacy
	privacyContent := operatorPageBody(h.cfg.Server.Branding.Content.Privacy.Body, lang)
	sharing, _ := json.MarshalIndent(privacy.Data.Sharing, "", "  ")
	thirdParty, _ := json.MarshalIndent(privacy.ThirdParty.Services, "", "  ")
	messageIfSoldReadonly := " readonly"
	if privacy.Data.Sold {
		messageIfSoldReadonly = ""
	}
	previewMessage := privacy.GetConsentMessage()
	if r.URL.Query().Get("preview") == "unsold" {
		previewMessage = privacy.Consent.Message
	} else if r.URL.Query().Get("preview") == "sold" {
		previewMessage = privacy.Consent.MessageIfSold
	}
	checked := func(value bool) string {
		if value {
			return " checked"
		}
		return ""
	}
	content := fmt.Sprintf(`<h1 class="page-title">%s</h1>
<p role="note">%s</p>
<form method="post" action="%s/privacy">
<input type="hidden" name="csrf_token" value="%s">
<h2>%s</h2><p>%s %s</p>
<input type="hidden" name="sold" value="false"><label><input type="checkbox" name="sold" value="true"%s> %s</label>
<p>%s</p>
<label for="sharing">%s</label><textarea id="sharing" name="sharing" rows="8">%s</textarea>
<h2>%s</h2>
<label for="message">%s</label><textarea id="message" name="message" rows="3">%s</textarea>
<label for="message_if_sold">%s</label><textarea id="message_if_sold" name="message_if_sold" rows="3"%s>%s</textarea>
<label for="policy_text">%s</label><input id="policy_text" name="policy_text" value="%s">
<label for="policy_url">%s</label><input id="policy_url" name="policy_url" value="%s">
<label for="accept">%s</label><input id="accept" name="accept" value="%s">
<label for="decline">%s</label><input id="decline" name="decline" value="%s">
<p>%s: %s</p>
<input type="hidden" name="show_preferences" value="false"><label><input type="checkbox" name="show_preferences" value="true"%s> %s</label>
<label for="preferences_text">%s</label><input id="preferences_text" name="preferences_text" value="%s">
<h2>%s</h2>
%s
<h2>%s</h2>
<label for="retention_period">%s</label><input id="retention_period" name="retention_period" value="%s">
<input type="hidden" name="export_available" value="false"><label><input type="checkbox" name="export_available" value="true"%s> %s</label>
<input type="hidden" name="deletion_available" value="false"><label><input type="checkbox" name="deletion_available" value="true"%s> %s</label>
<h2>%s</h2><label for="third_party">%s</label><textarea id="third_party" name="third_party" rows="8">%s</textarea>
<h2>%s</h2><p>%s</p><label for="privacy_content">%s</label><textarea id="privacy_content" name="privacy_content" rows="12" maxlength="262144">%s</textarea>
<h2>%s</h2><p class="cookie-banner-msg">%s</p><p><a href="%s/privacy?preview=unsold">%s</a> <a href="%s/privacy?preview=sold">%s</a></p>
<button class="btn btn-primary" type="submit">%s</button>
</form>`,
		template.HTMLEscapeString(i18n.T(lang, "privacy.title")), t("description"),
		template.HTMLEscapeString(h.basePath()),
		template.HTMLEscapeString(csrfTokenFromRequest(r)),
		t("data_policies"), t("stored_on_server"), template.HTMLEscapeString(i18n.T(lang, map[bool]string{true: "admin.privacy_editor.yes", false: "admin.privacy_editor.no"}[privacy.Data.StoredOnServer])),
		checked(privacy.Data.Sold), t("sell_or_share"), t("ccpa_implications"), t("sharing_conditions"), template.HTMLEscapeString(string(sharing)),
		t("consent_banner"), t("message_unsold"), template.HTMLEscapeString(privacy.Consent.Message), t("message_sold"), messageIfSoldReadonly, template.HTMLEscapeString(privacy.Consent.MessageIfSold),
		t("policy_link_text"), template.HTMLEscapeString(privacy.Consent.Policy.Text), t("policy_link_url"), template.HTMLEscapeString(privacy.Consent.Policy.URL),
		t("accept_label"), template.HTMLEscapeString(privacy.Consent.Buttons.Accept), t("decline_label"), template.HTMLEscapeString(privacy.Consent.Buttons.Decline),
		t("position"), t("bottom"),
		checked(privacy.Consent.ShowPreferences), t("show_preferences"), t("preferences_button_label"), template.HTMLEscapeString(privacy.Consent.PreferencesText),
		t("cookie_descriptions"), privacyCookieFields(privacy.Cookies, lang), t("data_retention"), t("retention_period"), template.HTMLEscapeString(privacy.Retention.Period),
		checked(privacy.Retention.ExportAvailable), t("data_export"), checked(privacy.Retention.DeletionAvailable), t("data_deletion"),
		t("third_party_services"), t("services_json"), template.HTMLEscapeString(string(thirdParty)),
		template.HTMLEscapeString(i18n.T(lang, "admin.operator_pages.privacy")), template.HTMLEscapeString(i18n.T(lang, "admin.operator_pages.description")), template.HTMLEscapeString(i18n.T(lang, "admin.operator_pages.content")), template.HTMLEscapeString(privacyContent),
		t("consent_preview"), template.HTMLEscapeString(previewMessage), template.HTMLEscapeString(h.basePath()),
		template.HTMLEscapeString(i18n.T(lang, "admin.privacy_preview.preview_unsold")), template.HTMLEscapeString(h.basePath()), template.HTMLEscapeString(i18n.T(lang, "admin.privacy_preview.preview_sold")),
		template.HTMLEscapeString(i18n.T(lang, "common.save")),
	)
	flash := ""
	if r.URL.Query().Get("saved") == "1" {
		flash = i18n.T(lang, "admin.privacy_editor.saved")
	}
	h.adminLayout(w, r, i18n.T(lang, "privacy.title"), "/privacy", template.HTML(content), flash, "")
}

func privacyCookieFields(cookies config.PrivacyCookiesConfig, lang string) string {
	t := func(key string) string {
		return template.HTMLEscapeString(i18n.T(lang, "admin.privacy_editor."+key))
	}
	var content strings.Builder
	writeCategory := func(name, label string, enabled bool, description string) {
		checked := ""
		if enabled {
			checked = " checked"
		}
		fmt.Fprintf(&content, `<fieldset><legend>%s</legend><input type="hidden" name="%s_enabled" value="false"><label><input type="checkbox" name="%s_enabled" value="true"%s> %s</label><label for="%s_description">%s</label><textarea id="%s_description" name="%s_description" rows="2">%s</textarea></fieldset>`,
			t(label), name, name, checked, t("enabled"), name, t("description"), name, name, template.HTMLEscapeString(description))
	}
	writeCategory("essential", "cookie_essential", cookies.Essential.Enabled, cookies.Essential.Description)
	writeCategory("preferences", "cookie_preferences", cookies.Preferences.Enabled, cookies.Preferences.Description)
	writeCategory("analytics", "cookie_analytics", cookies.Analytics.Enabled, cookies.Analytics.Description)
	fmt.Fprintf(&content, `<label for="analytics_suffix_not_sold">%s</label><textarea id="analytics_suffix_not_sold" name="analytics_suffix_not_sold" rows="2">%s</textarea><label for="analytics_suffix_sold">%s</label><textarea id="analytics_suffix_sold" name="analytics_suffix_sold" rows="2">%s</textarea>`, t("suffix_not_sold"), template.HTMLEscapeString(cookies.Analytics.DescriptionSuffixNotSold), t("suffix_sold"), template.HTMLEscapeString(cookies.Analytics.DescriptionSuffixSold))
	return content.String()
}

func (h *AdminHandler) AdminPrivacySave(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		h.adminLayout(w, r, i18n.T(lang, "privacy.title"), "/privacy", "", "", i18n.T(lang, "admin.privacy_editor.invalid_form"))
		return
	}
	privacy := h.cfg.Server.Privacy
	privacy.Data.Sold = formBool(r, "sold")
	if privacy.Data.Sold {
		privacy.Consent.MessageIfSold = r.FormValue("message_if_sold")
	}
	privacy.Consent.Message = r.FormValue("message")
	privacy.Consent.Policy.Text = r.FormValue("policy_text")
	privacy.Consent.Policy.URL = r.FormValue("policy_url")
	privacy.Consent.Buttons.Accept = r.FormValue("accept")
	privacy.Consent.Buttons.Decline = r.FormValue("decline")
	privacy.Consent.Position = "bottom"
	privacy.Consent.ShowPreferences = formBool(r, "show_preferences")
	privacy.Consent.PreferencesText = r.FormValue("preferences_text")
	privacy.Retention.Period = r.FormValue("retention_period")
	privacy.Retention.ExportAvailable = formBool(r, "export_available")
	privacy.Retention.DeletionAvailable = formBool(r, "deletion_available")
	privacy.Cookies.Essential.Description = r.FormValue("essential_description")
	privacy.Cookies.Essential.Enabled = formBool(r, "essential_enabled")
	privacy.Cookies.Preferences.Description = r.FormValue("preferences_description")
	privacy.Cookies.Preferences.Enabled = formBool(r, "preferences_enabled")
	privacy.Cookies.Analytics.Description = r.FormValue("analytics_description")
	privacy.Cookies.Analytics.DescriptionSuffixNotSold = r.FormValue("analytics_suffix_not_sold")
	privacy.Cookies.Analytics.DescriptionSuffixSold = r.FormValue("analytics_suffix_sold")
	privacy.Cookies.Analytics.Enabled = formBool(r, "analytics_enabled")
	if err := json.Unmarshal([]byte(r.FormValue("sharing")), &privacy.Data.Sharing); err != nil {
		h.writePrivacyError(w, r, lang, i18n.T(lang, "admin.privacy_editor.invalid_sharing"))
		return
	}
	if err := json.Unmarshal([]byte(r.FormValue("third_party")), &privacy.ThirdParty.Services); err != nil {
		h.writePrivacyError(w, r, lang, i18n.T(lang, "admin.privacy_editor.invalid_services"))
		return
	}
	if err := validateAdminPrivacy(privacy); err != nil {
		h.writePrivacyError(w, r, lang, err.Error())
		return
	}
	if err := h.saveOperatorPageLanguage("privacy", "md", lang, r.FormValue("privacy_content")); err != nil {
		h.writePrivacyError(w, r, lang, i18n.T(lang, "admin.operator_pages.invalid_content"))
		return
	}
	if err := h.saveAdminPrivacy(privacy); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		h.adminLayout(w, r, i18n.T(lang, "privacy.title"), "/privacy", "", "", i18n.T(lang, "admin.privacy_editor.save_failed"))
		return
	}
	h.recordAudit(r, nil, "admin.privacy.updated", "server.privacy", "")
	http.Redirect(w, r, h.basePath()+"/privacy?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) saveAdminPrivacy(privacy config.PrivacyConfig) error {
	if err := validateAdminPrivacy(privacy); err != nil {
		return err
	}
	if err := config.SetDropInValue(h.configDir, "privacy.yml", []string{"server", "privacy"}, privacy); err != nil {
		return err
	}
	h.cfg.Server.Privacy = privacy
	return nil
}

type adminPrivacyAPISettings struct {
	Data       config.PrivacyDataConfig    `json:"data"`
	Consent    config.ConsentConfig        `json:"consent"`
	Cookies    config.PrivacyCookiesConfig `json:"cookies"`
	Retention  config.PrivacyRetention     `json:"retention"`
	ThirdParty config.PrivacyThirdParty    `json:"third_party"`
}

// APIAdminPrivacy reads and updates the privacy policy settings exposed by the
// server-rendered privacy editor.
func (h *AdminHandler) APIAdminPrivacy(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		privacy := h.cfg.Server.Privacy
		jsonAdminOK(w, adminPrivacyAPISettings{Data: privacy.Data, Consent: privacy.Consent, Cookies: privacy.Cookies, Retention: privacy.Retention, ThirdParty: privacy.ThirdParty})
	case http.MethodPatch:
		var body adminPrivacyAPISettings
		if !decodeWebAPIJSON(w, r, &body) {
			return
		}
		privacy := h.cfg.Server.Privacy
		privacy.Data = body.Data
		privacy.Consent = body.Consent
		privacy.Cookies = body.Cookies
		privacy.Retention = body.Retention
		privacy.ThirdParty = body.ThirdParty
		if err := validateAdminPrivacy(privacy); err != nil {
			jsonAdminErr(w, http.StatusBadRequest, "VALIDATION_FAILED", err.Error())
			return
		}
		if err := h.saveAdminPrivacy(privacy); err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to save privacy settings")
			return
		}
		h.recordAudit(r, adminActorID(r), "admin.privacy.updated", "server.privacy", "")
		jsonAdminOK(w, map[string]bool{"saved": true})
	default:
		adminWebMethodNotAllowed(w)
	}
}

func (h *AdminHandler) writePrivacyError(w http.ResponseWriter, r *http.Request, lang, message string) {
	w.WriteHeader(http.StatusBadRequest)
	switch message {
	case "invalid_position":
		message = i18n.T(lang, "admin.privacy_editor.invalid_position")
	case "setting_too_long":
		message = i18n.T(lang, "admin.privacy_editor.setting_too_long")
	case "too_many_entries":
		message = i18n.T(lang, "admin.privacy_editor.too_many_entries")
	case "invalid_policy_url":
		message = i18n.T(lang, "admin.privacy_editor.invalid_policy_url")
	}
	h.adminLayout(w, r, i18n.T(lang, "privacy.title"), "/privacy", "", "", message)
}

func formBool(r *http.Request, key string) bool {
	for _, value := range r.Form[key] {
		if value == "true" {
			return true
		}
	}
	return false
}

func validateAdminPrivacy(privacy config.PrivacyConfig) error {
	if invalid := config.ValidatePrivacy(privacy); len(invalid) > 0 {
		return fmt.Errorf("%s", strings.Join(invalid, ", "))
	}
	return nil
}
