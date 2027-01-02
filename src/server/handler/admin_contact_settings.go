package handler

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"strings"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/notify"
)

type adminContactSettings struct {
	AdminEmail      string                       `json:"-"`
	SecurityEmail   string                       `json:"-"`
	AbuseEmail      string                       `json:"-"`
	GeneralEmail    string                       `json:"-"`
	PostmasterEmail string                       `json:"-"`
	DPOName         string                       `json:"-"`
	DPOEmail        string                       `json:"-"`
	Webhooks        map[string]map[string]string `json:"-"`
}

var adminContactRoles = []string{"admin", "security", "abuse", "general"}

func (h *AdminHandler) contactSettings() adminContactSettings {
	contact := h.cfg.Server.Contact
	return adminContactSettings{
		AdminEmail: contact.Admin.Email, SecurityEmail: contact.Security.Email,
		AbuseEmail: contact.Abuse.Email, GeneralEmail: contact.General.Email,
		PostmasterEmail: contact.Postmaster.Email, DPOName: contact.DPO.Name, DPOEmail: contact.DPO.Email,
		Webhooks: map[string]map[string]string{
			"admin": contact.Admin.WebhookURLs(), "security": contact.Security.WebhookURLs(),
			"abuse": contact.Abuse.WebhookURLs(), "general": contact.General.WebhookURLs(),
		},
	}
}

func (h *AdminHandler) applyContactSettings(settings adminContactSettings) {
	contact := &h.cfg.Server.Contact
	contact.Admin.Email, contact.Security.Email = settings.AdminEmail, settings.SecurityEmail
	contact.Abuse.Email, contact.General.Email = settings.AbuseEmail, settings.GeneralEmail
	contact.Postmaster.Email = settings.PostmasterEmail
	contact.DPO.Name, contact.DPO.Email = settings.DPOName, settings.DPOEmail
	for role, recipient := range map[string]*config.ContactRecipient{
		"admin": &contact.Admin, "security": &contact.Security,
		"abuse": &contact.Abuse, "general": &contact.General,
	} {
		values := settings.Webhooks[role]
		recipient.WebhooksTelegram = values["telegram"]
		recipient.WebhooksDiscord = values["discord"]
		recipient.WebhooksSlack = values["slack"]
		recipient.WebhooksGeneric = values["generic"]
	}
}

func validAdminContactSettings(settings adminContactSettings) bool {
	for _, address := range []string{settings.AdminEmail, settings.SecurityEmail, settings.AbuseEmail,
		settings.GeneralEmail, settings.PostmasterEmail, settings.DPOEmail} {
		if !validOptionalContactEmail(address) {
			return false
		}
	}
	if strings.ContainsAny(settings.DPOName, "\r\n\x00") || len(settings.Webhooks) != len(adminContactRoles) {
		return false
	}
	for _, role := range adminContactRoles {
		transports, exists := settings.Webhooks[role]
		if !exists || len(transports) != len(contactWebhookTransports) {
			return false
		}
		for key := range transports {
			if !isContactTransport(key) {
				return false
			}
		}
		for _, transport := range contactWebhookTransports {
			if !validOptionalWebhookURL(transport.key, transports[transport.key]) {
				return false
			}
		}
	}
	return true
}

func isContactTransport(candidate string) bool {
	for _, transport := range contactWebhookTransports {
		if transport.key == candidate {
			return true
		}
	}
	return false
}

func validOptionalContactEmail(value string) bool {
	if value == "" {
		return true
	}
	if len(value) > 254 || strings.ContainsAny(value, "\r\n\x00") {
		return false
	}
	address, err := mail.ParseAddress(value)
	return err == nil && address.Address == value
}

func validOptionalWebhookURL(transport, value string) bool {
	if value == "" {
		return true
	}
	if len(value) > 2048 || strings.ContainsAny(value, "\r\n\x00") {
		return false
	}
	parsed, err := url.ParseRequestURI(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return false
	}
	switch transport {
	case "telegram", "discord", "slack", "generic":
		return true
	default:
		return false
	}
}

func (h *AdminHandler) persistContactSettings(settings adminContactSettings, actor string) error {
	values := map[string]any{
		"contact.admin.email":      settings.AdminEmail,
		"contact.security.email":   settings.SecurityEmail,
		"contact.abuse.email":      settings.AbuseEmail,
		"contact.general.email":    settings.GeneralEmail,
		"contact.postmaster.email": settings.PostmasterEmail,
		"contact.dpo.name":         settings.DPOName,
		"contact.dpo.email":        settings.DPOEmail,
	}
	webhookValues := make(map[string]any)
	for _, role := range adminContactRoles {
		for _, transport := range contactWebhookTransports {
			webhookValues["contact."+role+".webhooks."+transport.key] = settings.Webhooks[role][transport.key]
		}
	}
	if h.store == nil {
		return fmt.Errorf("configuration store unavailable")
	}
	for key, value := range values {
		if err := h.store.SetConfigValue(key, fmt.Sprint(value), actor); err != nil {
			return err
		}
	}
	if err := config.SetConfigValues(h.configDir, values); err != nil {
		return err
	}
	if err := config.SetSecretConfigValues(h.configDir, webhookValues); err != nil {
		return err
	}
	h.applyContactSettings(settings)
	if h.webhookDispatcher != nil {
		if err := h.webhookDispatcher.EnsureConfiguredSecrets(); err != nil {
			return err
		}
	}
	return nil
}

// AdminContactSettings serves the server notification recipient settings page.
func (h *AdminHandler) AdminContactSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		h.saveAdminContactSettings(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	lang := i18n.LangFromContext(r.Context())
	flash := ""
	if r.URL.Query().Get("saved") == "1" {
		flash = i18n.T(lang, "admin.contact.saved")
	} else if role := r.URL.Query().Get("tested"); isAdminContactRole(role) {
		flash = i18n.T(lang, "admin.contact.test_queued")
	}
	h.adminLayout(w, r, i18n.T(lang, "admin.contact.title"), "/contact", contactSettingsContent(lang, h.contactSettings(), csrfTokenFromRequest(r)), flash, "")
}

func (h *AdminHandler) saveAdminContactSettings(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.renderAdminContactSettingsError(w, r, "admin.contact.invalid")
		return
	}
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusSeeOther)
		return
	}
	settings := adminContactSettingsFromForm(r)
	previous := h.contactSettings()
	for _, role := range adminContactRoles {
		for _, transport := range contactWebhookTransports {
			posted := r.PostFormValue("contact." + role + ".webhooks_" + transport.key)
			stored := previous.Webhooks[role][transport.key]
			if stored != posted && jsonutil.SanitizeText(stored, "url") == posted {
				settings.Webhooks[role][transport.key] = stored
			}
		}
	}
	if !validAdminContactSettings(settings) {
		h.renderAdminContactSettingsError(w, r, "admin.contact.invalid")
		return
	}
	if err := h.persistContactSettings(settings, admin.Username); err != nil {
		h.renderAdminContactSettingsError(w, r, "admin.contact.save_failed")
		return
	}
	h.recordAudit(r, &admin.ID, "contact_settings_updated", "contact", "contact recipients and webhook endpoints updated")
	http.Redirect(w, r, h.basePath()+"/contact?saved=1", http.StatusSeeOther)
}

// AdminContactSettingsTest sends a sample through one saved contact role.
func (h *AdminHandler) AdminContactSettingsTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil || !isAdminContactRole(r.PostFormValue("role")) {
		h.renderAdminContactSettingsError(w, r, "admin.contact.invalid")
		return
	}
	role := r.PostFormValue("role")
	if err := h.sendAdminContactTest(r, role); err != nil {
		h.renderAdminContactSettingsError(w, r, "admin.contact.test_failed")
		return
	}
	http.Redirect(w, r, h.basePath()+"/contact?tested="+url.QueryEscape(role), http.StatusSeeOther)
}

func adminContactSettingsFromForm(r *http.Request) adminContactSettings {
	settings := adminContactSettings{
		AdminEmail: r.PostFormValue("contact.admin.email"), SecurityEmail: r.PostFormValue("contact.security.email"),
		AbuseEmail: r.PostFormValue("contact.abuse.email"), GeneralEmail: r.PostFormValue("contact.general.email"),
		PostmasterEmail: r.PostFormValue("contact.postmaster.email"), DPOName: r.PostFormValue("contact.dpo.name"),
		DPOEmail: r.PostFormValue("contact.dpo.email"), Webhooks: make(map[string]map[string]string, len(adminContactRoles)),
	}
	for _, role := range adminContactRoles {
		settings.Webhooks[role] = make(map[string]string, len(contactWebhookTransports))
		for _, transport := range contactWebhookTransports {
			settings.Webhooks[role][transport.key] = r.PostFormValue("contact." + role + ".webhooks_" + transport.key)
		}
	}
	return settings
}

func (h *AdminHandler) renderAdminContactSettingsError(w http.ResponseWriter, r *http.Request, key string) {
	lang := i18n.LangFromContext(r.Context())
	h.adminLayout(w, r, i18n.T(lang, "admin.contact.title"), "/contact", contactSettingsContent(lang, h.contactSettings(), csrfTokenFromRequest(r)), "", i18n.T(lang, key))
}

func isAdminContactRole(role string) bool {
	for _, candidate := range adminContactRoles {
		if candidate == role {
			return true
		}
	}
	return false
}

func (h *AdminHandler) sendAdminContactTest(r *http.Request, role string) error {
	settings := h.contactSettings()
	email := map[string]string{
		"admin": settings.AdminEmail, "security": settings.SecurityEmail,
		"abuse": settings.AbuseEmail, "general": settings.GeneralEmail,
	}[role]
	if email == "" && role == "abuse" {
		email = settings.GeneralEmail
	}
	if email == "" {
		email = settings.AdminEmail
	}
	var deliveryErr error
	if email != "" {
		if h.emailService == nil {
			deliveryErr = fmt.Errorf("email service unavailable")
		} else if err := h.emailService.SendTestEmail(email, h.version); err != nil {
			deliveryErr = err
		}
	}
	webhooks := effectiveContactWebhooks(settings, role)
	if email == "" && !hasConfiguredWebhook(webhooks) {
		return fmt.Errorf("no contact destinations are configured")
	}
	if h.webhookDispatcher != nil {
		if hasConfiguredWebhook(webhooks) {
			if err := h.webhookDispatcher.DispatchForRequest(r.Context(), role, notify.WebhookEvent{
				Event: "contact.test", Subject: i18n.T(i18n.LangFromContext(r.Context()), "admin.contact.test_subject"),
				Body: "This is a test notification.", Severity: "info",
			}, isOverlayContactRequest(r)); err != nil && deliveryErr == nil {
				deliveryErr = err
			}
		}
	} else {
		if hasConfiguredWebhook(webhooks) && deliveryErr == nil {
			deliveryErr = fmt.Errorf("webhook dispatcher unavailable")
		}
	}
	if deliveryErr != nil {
		return deliveryErr
	}
	h.recordAudit(r, adminActorID(r), "contact_test_sent", "contact."+role, "sample notification queued")
	return nil
}

func isOverlayContactRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(hostnameOnly(r.Host), "."))
	return strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p")
}

func effectiveContactWebhooks(settings adminContactSettings, role string) map[string]string {
	values := make(map[string]string, len(contactWebhookTransports))
	fallbacks := map[string][]string{
		"admin":    {},
		"security": {"admin"},
		"abuse":    {"general", "admin"},
		"general":  {"admin"},
	}[role]
	for _, transport := range contactWebhookTransports {
		value := settings.Webhooks[role][transport.key]
		for _, fallback := range fallbacks {
			if value == "" {
				value = settings.Webhooks[fallback][transport.key]
			}
		}
		values[transport.key] = value
	}
	return values
}

func hasConfiguredWebhook(values map[string]string) bool {
	for _, endpoint := range values {
		if endpoint != "" {
			return true
		}
	}
	return false
}

func contactSettingsAPIValues(settings adminContactSettings) map[string]string {
	values := map[string]string{
		"contact.admin.email":      settings.AdminEmail,
		"contact.security.email":   settings.SecurityEmail,
		"contact.abuse.email":      settings.AbuseEmail,
		"contact.general.email":    settings.GeneralEmail,
		"contact.postmaster.email": settings.PostmasterEmail,
		"contact.dpo.name":         settings.DPOName,
		"contact.dpo.email":        settings.DPOEmail,
	}
	for _, role := range adminContactRoles {
		for _, transport := range contactWebhookTransports {
			values["contact."+role+".webhooks."+transport.key] = settings.Webhooks[role][transport.key]
		}
	}
	return values
}

// APIAdminContactSettings exposes recipient settings and webhook URLs only.
func (h *AdminHandler) APIAdminContactSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		jsonAdminOK(w, contactSettingsAPIValues(h.contactSettings()))
	case http.MethodPatch:
		r.Body = http.MaxBytesReader(w, r.Body, maxWebAPIBytes)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var input map[string]json.RawMessage
		if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Invalid contact settings")
			return
		}
		settings := h.contactSettings()
		values := contactSettingsAPIValues(settings)
		for key, raw := range input {
			if _, exists := values[key]; !exists {
				jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Invalid contact setting key")
				return
			}
			var value string
			if string(raw) == "null" || json.Unmarshal(raw, &value) != nil {
				jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Invalid contact setting value")
				return
			}
			if strings.Contains(key, ".webhooks.") && values[key] != value && jsonutil.SanitizeText(values[key], "url") == value {
				continue
			}
			values[key] = value
		}
		if len(input) == 0 {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Contact settings are empty")
			return
		}
		settings = settingsFromAPIValues(values)
		if !validAdminContactSettings(settings) {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Invalid contact settings")
			return
		}
		if err := h.persistContactSettings(settings, "api"); err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to save contact settings")
			return
		}
		h.recordAudit(r, adminActorID(r), "contact_settings_updated", "contact", "contact recipients and webhook endpoints updated")
		jsonAdminOK(w, contactSettingsAPIValues(h.contactSettings()))
	default:
		adminWebMethodNotAllowed(w)
	}
}

func settingsFromAPIValues(values map[string]string) adminContactSettings {
	settings := adminContactSettings{
		AdminEmail: values["contact.admin.email"], SecurityEmail: values["contact.security.email"],
		AbuseEmail: values["contact.abuse.email"], GeneralEmail: values["contact.general.email"],
		PostmasterEmail: values["contact.postmaster.email"], DPOName: values["contact.dpo.name"],
		DPOEmail: values["contact.dpo.email"], Webhooks: make(map[string]map[string]string, len(adminContactRoles)),
	}
	for _, role := range adminContactRoles {
		settings.Webhooks[role] = make(map[string]string, len(contactWebhookTransports))
		for _, transport := range contactWebhookTransports {
			settings.Webhooks[role][transport.key] = values["contact."+role+".webhooks."+transport.key]
		}
	}
	return settings
}

// APIAdminContactTest queues a sample email and webhook event for one role.
func (h *AdminHandler) APIAdminContactTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		adminWebMethodNotAllowed(w)
		return
	}
	var body struct {
		Role string `json:"role"`
	}
	if !decodeWebAPIJSON(w, r, &body) {
		return
	}
	if !isAdminContactRole(body.Role) {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Invalid contact role")
		return
	}
	if err := h.sendAdminContactTest(r, body.Role); err != nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "DELIVERY_FAILED", "The sample notification could not be queued")
		return
	}
	jsonAdminOK(w, map[string]bool{"queued": true})
}
