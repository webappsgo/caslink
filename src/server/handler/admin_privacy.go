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
	policyURL := privacy.Consent.PolicyURL
	if policyURL == "" {
		policyURL = privacy.Consent.Policy.URL
	}
	policyVersion := privacy.Consent.PolicyVersion
	if policyVersion == "" {
		policyVersion = privacy.Consent.Policy.Version
	}
	privacyContent := operatorPageBody(h.cfg.Server.Branding.Content.Privacy.Body, lang)
	sharing, _ := json.MarshalIndent(privacy.Data.Sharing, "", "  ")
	thirdParty, _ := json.MarshalIndent(privacy.ThirdParty.Services, "", "  ")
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
<label for="policy_url">%s</label><input id="policy_url" name="policy_url" value="%s">
<label for="policy_version">%s</label><input id="policy_version" name="policy_version" value="%s">
<h2>%s</h2>
<input type="hidden" name="preferences_enabled" value="false"><label><input type="checkbox" name="preferences_enabled" value="true"%s> %s</label>
<input type="hidden" name="analytics_enabled" value="false"><label><input type="checkbox" name="analytics_enabled" value="true"%s> %s</label>
<h2>%s</h2>
<label for="retention_period">%s</label><input id="retention_period" name="retention_period" value="%s">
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
		t("consent_banner"), t("message_unsold"), template.HTMLEscapeString(privacy.Consent.Message), t("message_sold"), map[bool]string{true: "", false: " readonly"}[privacy.Data.Sold], template.HTMLEscapeString(privacy.Consent.MessageIfSold),
		t("policy_link_url"), template.HTMLEscapeString(policyURL), t("policy_version"), template.HTMLEscapeString(policyVersion),
		t("cookie_descriptions"), checked(privacy.Cookies.PreferencesEnabled), t("cookie_preferences"), checked(privacy.Cookies.AnalyticsEnabled), t("cookie_analytics"), t("data_retention"), t("retention_period"), template.HTMLEscapeString(privacy.Retention.Period),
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
	privacy.Consent.MessageIfSold = r.FormValue("message_if_sold")
	privacy.Consent.Message = r.FormValue("message")
	privacy.Consent.PolicyURL = r.FormValue("policy_url")
	privacy.Consent.PolicyVersion = r.FormValue("policy_version")
	privacy.Retention.Period = r.FormValue("retention_period")
	privacy.Cookies.PreferencesEnabled = formBool(r, "preferences_enabled")
	privacy.Cookies.Preferences.Enabled = privacy.Cookies.PreferencesEnabled
	privacy.Cookies.AnalyticsEnabled = formBool(r, "analytics_enabled")
	privacy.Cookies.Analytics.Enabled = privacy.Cookies.AnalyticsEnabled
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
	if err := config.SetDropInValue(h.configDir, "privacy.yml", []string{"privacy"}, privacy); err != nil {
		return err
	}
	h.cfg.Server.Privacy = privacy
	return nil
}

type adminPrivacyAPISettings struct {
	Data struct {
		Sold           bool                    `json:"sold"`
		StoredOnServer bool                    `json:"stored_on_server"`
		Sharing        []config.PrivacySharing `json:"sharing"`
	} `json:"data"`
	Consent struct {
		Message       string `json:"message"`
		MessageSold   string `json:"message_sold"`
		PolicyURL     string `json:"policy_url"`
		PolicyVersion string `json:"policy_version"`
	} `json:"consent"`
	Cookies struct {
		PreferencesEnabled bool `json:"preferences_enabled"`
		AnalyticsEnabled   bool `json:"analytics_enabled"`
	} `json:"cookies"`
	Retention struct {
		Period string `json:"period"`
	} `json:"retention"`
	ThirdParty struct {
		Services []config.PrivacyThirdPartyService `json:"services"`
	} `json:"third_party"`
}

func adminPrivacySettings(privacy config.PrivacyConfig) adminPrivacyAPISettings {
	preferencesEnabled := privacy.Cookies.PreferencesEnabled || privacy.Cookies.Preferences.Enabled
	analyticsEnabled := privacy.Cookies.AnalyticsEnabled || privacy.Cookies.Analytics.Enabled
	policyURL := privacy.Consent.PolicyURL
	if policyURL == "" {
		policyURL = privacy.Consent.Policy.URL
	}
	policyVersion := privacy.Consent.PolicyVersion
	if policyVersion == "" {
		policyVersion = privacy.Consent.Policy.Version
	}
	return adminPrivacyAPISettings{
		Data: struct {
			Sold           bool                    `json:"sold"`
			StoredOnServer bool                    `json:"stored_on_server"`
			Sharing        []config.PrivacySharing `json:"sharing"`
		}{Sold: privacy.Data.Sold, StoredOnServer: privacy.Data.StoredOnServer, Sharing: privacy.Data.Sharing},
		Consent: struct {
			Message       string `json:"message"`
			MessageSold   string `json:"message_sold"`
			PolicyURL     string `json:"policy_url"`
			PolicyVersion string `json:"policy_version"`
		}{Message: privacy.Consent.Message, MessageSold: privacy.Consent.MessageIfSold, PolicyURL: policyURL, PolicyVersion: policyVersion},
		Cookies: struct {
			PreferencesEnabled bool `json:"preferences_enabled"`
			AnalyticsEnabled   bool `json:"analytics_enabled"`
		}{PreferencesEnabled: preferencesEnabled, AnalyticsEnabled: analyticsEnabled},
		Retention: struct {
			Period string `json:"period"`
		}{Period: privacy.Retention.Period},
		ThirdParty: struct {
			Services []config.PrivacyThirdPartyService `json:"services"`
		}{Services: privacy.ThirdParty.Services},
	}
}

// APIAdminPrivacy reads and updates the privacy policy settings exposed by the
// server-rendered privacy editor.
func (h *AdminHandler) APIAdminPrivacy(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		jsonAdminOK(w, adminPrivacySettings(h.cfg.Server.Privacy))
	case http.MethodPatch:
		var body adminPrivacyAPISettings
		if !decodeWebAPIJSON(w, r, &body) {
			return
		}
		privacy := h.cfg.Server.Privacy
		privacy.Data.Sold = body.Data.Sold
		privacy.Data.Sharing = body.Data.Sharing
		privacy.Consent.Message = body.Consent.Message
		privacy.Consent.MessageIfSold = body.Consent.MessageSold
		privacy.Consent.PolicyURL = body.Consent.PolicyURL
		privacy.Consent.PolicyVersion = body.Consent.PolicyVersion
		privacy.Cookies.PreferencesEnabled = body.Cookies.PreferencesEnabled
		privacy.Cookies.Preferences.Enabled = body.Cookies.PreferencesEnabled
		privacy.Cookies.AnalyticsEnabled = body.Cookies.AnalyticsEnabled
		privacy.Cookies.Analytics.Enabled = body.Cookies.AnalyticsEnabled
		privacy.Retention.Period = body.Retention.Period
		privacy.ThirdParty.Services = body.ThirdParty.Services
		if err := validateAdminPrivacy(privacy); err != nil {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
		if err := h.saveAdminPrivacy(privacy); err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to save privacy settings")
			return
		}
		h.recordAudit(r, adminActorID(r), "config.updated", "server.privacy", "")
		jsonAdminOK(w, adminPrivacySettings(privacy))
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
