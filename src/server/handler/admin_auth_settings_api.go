package handler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/webappsgo/caslink/src/config"
)

func (h *AdminHandler) AdminAuthSettingsAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		jsonAdminOK(w, map[string]any{"settings": h.adminAuthSettings()})
	case http.MethodPatch:
		h.patchAdminAuthSettings(w, r)
	default:
		jsonAdminErr(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
	}
}

func (h *AdminHandler) adminAuthSettings() map[string]any {
	policy := config.EffectivePasswordPolicy(h.cfg.Server.Security.Password, h.cfg.Server.Compliance)
	settings := map[string]any{
		"security": map[string]any{
			"password": map[string]any{
				"min_length": policy.MinLength, "require_uppercase": policy.RequireUppercase,
				"require_lowercase": policy.RequireLowercase, "require_number": policy.RequireNumber,
				"require_special": policy.RequireSpecial, "max_age_days": policy.MaxAgeDays,
				"history_count": policy.HistoryCount,
			},
			"mfa": map[string]any{"enabled": h.cfg.Server.Security.MFA.Enabled, "methods": h.cfg.Server.Security.MFA.Methods},
		},
		"session": map[string]any{
			"admin":              map[string]any{"idle_timeout": h.cfg.Server.Session.Admin.IdleTimeout},
			"user":               map[string]any{"idle_timeout": h.cfg.Server.Session.User.IdleTimeout},
			"extend_on_activity": h.cfg.Server.Session.ExtendOnActivity,
		},
		"auth": map[string]any{
			"oidc": map[string]any{"enabled": h.cfg.Server.Auth.OIDC.Enabled, "providers": providerSummariesOIDC(h.cfg.Server.Auth.OIDC.Providers)},
			"ldap": map[string]any{"enabled": h.cfg.Server.Auth.LDAP.Enabled, "providers": providerSummariesLDAP(h.cfg.Server.Auth.LDAP.Providers)},
			"saml": map[string]any{"enabled": h.cfg.Server.Auth.SAML.Enabled, "providers": providerSummariesSAML(h.cfg.Server.Auth.SAML.Providers)},
		},
	}
	return settings
}

func providerSummariesOIDC(providers []config.OIDCProvider) []map[string]any {
	summaries := make([]map[string]any, 0, len(providers))
	for _, provider := range providers {
		summaries = append(summaries, map[string]any{"name": provider.Name, "display_name": provider.DisplayName, "enabled": provider.IsEnabled()})
	}
	return summaries
}

func providerSummariesLDAP(providers []config.LDAPProvider) []map[string]any {
	summaries := make([]map[string]any, 0, len(providers))
	for _, provider := range providers {
		enabled := provider.Enabled == nil || *provider.Enabled
		summaries = append(summaries, map[string]any{"name": provider.Name, "display_name": provider.DisplayName, "enabled": enabled})
	}
	return summaries
}

func providerSummariesSAML(providers []config.SAMLProvider) []map[string]any {
	summaries := make([]map[string]any, 0, len(providers))
	for _, provider := range providers {
		enabled := provider.Enabled == nil || *provider.Enabled
		summaries = append(summaries, map[string]any{"name": provider.Name, "display_name": provider.DisplayName, "enabled": enabled})
	}
	return summaries
}

var adminAuthSettingTypes = map[string]string{
	"security.password.min_length": "int", "security.password.require_uppercase": "bool",
	"security.password.require_lowercase": "bool", "security.password.require_number": "bool",
	"security.password.require_special": "bool", "security.password.max_age_days": "int",
	"security.password.history_count": "int", "security.mfa.enabled": "bool",
	"security.mfa.methods": "methods", "session.admin.idle_timeout": "seconds",
	"session.user.idle_timeout": "seconds", "session.extend_on_activity": "bool",
	"auth.oidc.enabled": "bool", "auth.ldap.enabled": "bool", "auth.saml.enabled": "bool",
}

func (h *AdminHandler) patchAdminAuthSettings(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.UseNumber()
	var body map[string]json.RawMessage
	if err := decoder.Decode(&body); err != nil || body == nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Request body must be one JSON object")
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Request body must contain one JSON object")
		return
	}
	flat := make(map[string]json.RawMessage)
	for section, raw := range body {
		var nested map[string]json.RawMessage
		if json.Unmarshal(raw, &nested) != nil || nested == nil {
			jsonAdminErr(w, http.StatusBadRequest, "UNKNOWN_FIELD", "Settings must be nested by configuration section")
			return
		}
		if err := flattenSecuritySettings(nested, section, flat); err != nil {
			jsonAdminErr(w, http.StatusBadRequest, "UNKNOWN_FIELD", "Unknown authentication setting")
			return
		}
	}
	if len(flat) == 0 {
		jsonAdminErr(w, http.StatusBadRequest, "UNKNOWN_FIELD", "At least one authentication setting is required")
		return
	}
	values := make(map[string]any, len(flat))
	for key, raw := range flat {
		kind, ok := adminAuthSettingTypes[key]
		if !ok {
			jsonAdminErr(w, http.StatusBadRequest, "UNKNOWN_FIELD", "Unknown authentication setting")
			return
		}
		value, err := parseAdminAuthValue(key, raw, kind)
		if err != nil {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_SETTING", "Invalid value for "+key)
			return
		}
		values[key] = value
	}
	if h.cfg.Server.Compliance.HIPAA || h.cfg.Server.Compliance.SOC2 || h.cfg.Server.Compliance.PCIDSS {
		password := h.cfg.Server.Security.Password
		if value, ok := values["security.password.min_length"]; ok {
			password.MinLength = int(value.(int64))
		}
		if value, ok := values["security.password.max_age_days"]; ok {
			password.MaxAgeDays = int(value.(int64))
		}
		if value, ok := values["security.password.history_count"]; ok {
			password.HistoryCount = int(value.(int64))
		}
		if value, ok := values["security.password.require_uppercase"]; ok {
			password.RequireUppercase = value.(bool)
		}
		if value, ok := values["security.password.require_number"]; ok {
			password.RequireNumber = value.(bool)
		}
		if value, ok := values["security.password.require_special"]; ok {
			password.RequireSpecial = value.(bool)
		}
		if password.MinLength < 12 || password.MaxAgeDays < 90 || password.HistoryCount < 12 || !password.RequireUppercase || !password.RequireNumber || !password.RequireSpecial {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_SETTING", "Authentication settings do not meet the active compliance policy")
			return
		}
	}
	methods := h.cfg.Server.Security.MFA.Methods
	if configured, ok := values["security.mfa.methods"].([]string); ok {
		methods = configured
	}
	mfaEnabled := h.cfg.Server.Security.MFA.Enabled
	if enabled, ok := values["security.mfa.enabled"].(bool); ok {
		mfaEnabled = enabled
	}
	_, enabledChanged := values["security.mfa.enabled"]
	_, methodsChanged := values["security.mfa.methods"]
	mfaPolicyChanged := enabledChanged || methodsChanged
	operatorToken := false
	if bearer, ok := getBearerFromRequest(r); ok {
		operatorToken = bearer.Operator
	}
	if mfaEnabled && mfaPolicyChanged && !operatorToken && !h.authenticatedAdminHasAllowedFactor(r, methods) {
		jsonAdminErr(w, http.StatusConflict, "OWN_2FA_REQUIRED", "Set up TOTP or a passkey on this administrator account before requiring MFA")
		return
	}
	if err := config.SetConfigValues(h.configDir, values); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "CONFIG_SAVE_FAILED", "Unable to save authentication settings")
		return
	}
	admin := h.getAdminFromSession(r)
	actor := "api"
	if admin != nil {
		actor = admin.Username
	}
	for key, value := range values {
		stored := fmt.Sprint(value)
		if kind := adminAuthSettingTypes[key]; kind == "methods" {
			encoded, _ := json.Marshal(value)
			stored = string(encoded)
		}
		if err := h.store.SetConfigValue(key, stored, actor); err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "CONFIG_SAVE_FAILED", "Unable to save authentication settings")
			return
		}
	}
	h.applyAdminAuthSettings(values)
	jsonAdminOK(w, map[string]any{"settings": h.adminAuthSettings()})
}

func (h *AdminHandler) authenticatedAdminHasAllowedFactor(r *http.Request, methods []string) bool {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		if id := adminActorID(r); id != nil {
			loaded, err := h.authService.GetAdminByID(r.Context(), *id)
			if err == nil {
				admin = loaded
			}
		}
	}
	if admin == nil {
		return false
	}
	for _, method := range methods {
		if method == "totp" && admin.TOTPEnabled {
			return true
		}
		if method != "passkey" {
			continue
		}
		passkey, err := h.authService.HasPasskeyCredentials(r.Context(), "admin", admin.ID)
		if err == nil && passkey {
			return true
		}
	}
	return false
}

func parseAdminAuthValue(key string, raw json.RawMessage, kind string) (any, error) {
	raw = bytes.TrimSpace(raw)
	switch kind {
	case "bool":
		if !bytes.Equal(raw, []byte("true")) && !bytes.Equal(raw, []byte("false")) {
			return nil, fmt.Errorf("expected a boolean")
		}
		var value bool
		err := json.Unmarshal(raw, &value)
		return value, err
	case "int", "seconds":
		if len(raw) == 0 || (raw[0] < '0' || raw[0] > '9') && raw[0] != '-' {
			return nil, fmt.Errorf("expected an integer")
		}
		var number json.Number
		if err := json.Unmarshal(raw, &number); err != nil {
			return nil, err
		}
		value, err := number.Int64()
		minimum, maximum := int64(0), int64(100)
		if key == "security.password.min_length" {
			minimum, maximum = 8, 128
		}
		if key == "security.password.max_age_days" {
			maximum = 3650
		}
		if kind == "seconds" {
			minimum, maximum = 1, 2_147_483_647
		}
		if err != nil || value < minimum || value > maximum {
			return nil, fmt.Errorf("out of range")
		}
		return value, nil
	case "methods":
		var methods []string
		if err := json.Unmarshal(raw, &methods); err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for _, method := range methods {
			if method != "totp" && method != "passkey" || seen[method] {
				return nil, fmt.Errorf("invalid MFA method")
			}
			seen[method] = true
		}
		if len(methods) == 0 {
			return nil, fmt.Errorf("at least one MFA method is required")
		}
		return methods, nil
	default:
		return nil, fmt.Errorf("unsupported setting")
	}
}

func (h *AdminHandler) applyAdminAuthSettings(values map[string]any) {
	password := &h.cfg.Server.Security.Password
	for key, value := range values {
		switch key {
		case "security.password.min_length":
			password.MinLength = int(value.(int64))
		case "security.password.require_uppercase":
			password.RequireUppercase = value.(bool)
		case "security.password.require_lowercase":
			password.RequireLowercase = value.(bool)
		case "security.password.require_number":
			password.RequireNumber = value.(bool)
		case "security.password.require_special":
			password.RequireSpecial = value.(bool)
		case "security.password.max_age_days":
			password.MaxAgeDays = int(value.(int64))
		case "security.password.history_count":
			password.HistoryCount = int(value.(int64))
		case "security.mfa.enabled":
			h.cfg.Server.Security.MFA.Enabled = value.(bool)
		case "security.mfa.methods":
			h.cfg.Server.Security.MFA.Methods = value.([]string)
		case "session.admin.idle_timeout":
			h.cfg.Server.Session.Admin.IdleTimeout = int(value.(int64))
		case "session.user.idle_timeout":
			h.cfg.Server.Session.User.IdleTimeout = int(value.(int64))
		case "session.extend_on_activity":
			h.cfg.Server.Session.ExtendOnActivity = value.(bool)
		case "auth.oidc.enabled":
			h.cfg.Server.Auth.OIDC.Enabled = value.(bool)
		case "auth.ldap.enabled":
			h.cfg.Server.Auth.LDAP.Enabled = value.(bool)
		case "auth.saml.enabled":
			h.cfg.Server.Auth.SAML.Enabled = value.(bool)
		}
	}
	h.cfg.Security = h.cfg.Server.Security
	if h.authService != nil {
		h.authService.SetPasswordPolicy(config.EffectivePasswordPolicy(*password, h.cfg.Server.Compliance))
		h.authService.SetSessionIdleTimeouts(
			time.Duration(h.cfg.Server.Session.Admin.IdleTimeout)*time.Second,
			time.Duration(h.cfg.Server.Session.User.IdleTimeout)*time.Second,
			h.cfg.Server.Session.ExtendOnActivity,
		)
	}
}
