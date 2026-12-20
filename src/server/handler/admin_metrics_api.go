package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/webappsgo/caslink/src/config"
	appmetrics "github.com/webappsgo/caslink/src/metrics"
)

func (h *AdminHandler) APIAdminMetrics(w http.ResponseWriter, r *http.Request) {
	if h.cfg == nil || h.configDir == "" {
		jsonAdminErr(w, http.StatusServiceUnavailable, "CONFIG_UNAVAILABLE", "Metrics settings are unavailable")
		return
	}
	switch r.Method {
	case http.MethodGet:
		m := h.cfg.Server.Metrics
		hasSecret := func(key string) (bool, error) {
			_, found, err := config.GetSecretValue(h.configDir, key)
			return found, err
		}
		hasPushToken, err := hasSecret("metrics.loki.token.push")
		if err != nil {
			jsonAdminErr(w, http.StatusServiceUnavailable, "CONFIG_UNAVAILABLE", "Metrics credentials are unavailable")
			return
		}
		hasUsername, err := hasSecret("metrics.loki.username")
		if err != nil {
			jsonAdminErr(w, http.StatusServiceUnavailable, "CONFIG_UNAVAILABLE", "Metrics credentials are unavailable")
			return
		}
		hasPassword, err := hasSecret("metrics.loki.password")
		if err != nil {
			jsonAdminErr(w, http.StatusServiceUnavailable, "CONFIG_UNAVAILABLE", "Metrics credentials are unavailable")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		jsonAdminOK(w, map[string]any{
			"enabled": m.Enabled, "root_enabled": m.Root.Enabled,
			"include_system": m.IncludeSystem, "include_runtime": m.IncludeRuntime,
			"allow_unauthenticated": m.Auth.AllowUnauthenticated,
			"tokens":                map[string]bool{"prometheus": m.Auth.Tokens.Prometheus != "", "grafana": m.Auth.Tokens.Grafana != "", "loki": m.Auth.Tokens.Loki != ""},
			"loki": map[string]any{"enabled": m.Loki.Enabled, "url": m.Loki.URL, "tenant": m.Loki.Tenant, "environment": m.Loki.Environment, "debug": m.Loki.Debug,
				"credentials": map[string]bool{"push_token": hasPushToken, "username": hasUsername, "password": hasPassword}},
		})
	case http.MethodPatch:
		h.apiAdminMetricsPatch(w, r)
	default:
		adminWebMethodNotAllowed(w)
	}
}

func (h *AdminHandler) apiAdminMetricsPatch(w http.ResponseWriter, r *http.Request) {
	var fields map[string]json.RawMessage
	if !decodeWebAPIJSON(w, r, &fields) {
		return
	}
	allowed := map[string]bool{"enabled": true, "root_enabled": true, "include_system": true, "include_runtime": true, "allow_unauthenticated": true, "prometheus_token": true, "grafana_token": true, "loki_token": true,
		"loki_enabled": true, "loki_url": true, "loki_tenant": true, "loki_environment": true, "loki_debug": true, "loki_push_token": true, "loki_username": true, "loki_password": true}
	if len(fields) == 0 {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTING", "At least one metrics setting is required")
		return
	}
	for key := range fields {
		if !allowed[key] {
			jsonAdminErr(w, http.StatusBadRequest, "UNKNOWN_SETTING", "Unknown metrics setting")
			return
		}
	}
	updated := h.cfg.Server.Metrics
	booleans := map[string]*bool{}
	m := &updated
	booleans["enabled"], booleans["root_enabled"] = &m.Enabled, &m.Root.Enabled
	booleans["include_system"], booleans["include_runtime"] = &m.IncludeSystem, &m.IncludeRuntime
	booleans["allow_unauthenticated"] = &m.Auth.AllowUnauthenticated
	booleans["loki_enabled"], booleans["loki_debug"] = &m.Loki.Enabled, &m.Loki.Debug
	for key, target := range booleans {
		if raw, ok := fields[key]; ok {
			var value bool
			if json.Unmarshal(raw, &value) != nil {
				jsonAdminErr(w, http.StatusBadRequest, "VALIDATION_FAILED", "Metrics boolean settings must be true or false")
				return
			}
			*target = value
		}
	}
	for key, target := range map[string]*string{"loki_url": &m.Loki.URL, "loki_tenant": &m.Loki.Tenant, "loki_environment": &m.Loki.Environment} {
		if raw, ok := fields[key]; ok {
			if json.Unmarshal(raw, target) != nil || len(*target) > 2048 || strings.ContainsAny(*target, "\x00\r\n") {
				jsonAdminErr(w, http.StatusBadRequest, "VALIDATION_FAILED", "Loki settings contain an invalid value")
				return
			}
		}
	}
	if m.Loki.Enabled || m.Loki.URL != "" {
		if err := appmetrics.ValidateLokiPushURL(m.Loki.URL); err != nil {
			jsonAdminErr(w, http.StatusBadRequest, "VALIDATION_FAILED", "Loki must use a valid push URL ending in /loki/api/v1/push")
			return
		}
	}
	secretInputs := map[string]string{}
	for field, secret := range map[string]string{"loki_push_token": "metrics.loki.token.push", "loki_username": "metrics.loki.username", "loki_password": "metrics.loki.password"} {
		raw, ok := fields[field]
		if !ok {
			continue
		}
		var value string
		if json.Unmarshal(raw, &value) != nil || len(value) > 4096 || strings.ContainsAny(value, "\x00\r\n") {
			jsonAdminErr(w, http.StatusBadRequest, "VALIDATION_FAILED", "Loki credentials contain an invalid value")
			return
		}
		if value != "xxxxx" {
			secretInputs[secret] = value
		}
	}
	if err := validateLokiAdminCredentials(h.configDir, secretInputs); err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "VALIDATION_FAILED", "Configure either a Loki bearer token or a complete Basic credential pair")
		return
	}
	secrets := make(map[string]string)
	for _, service := range []string{"prometheus", "grafana", "loki"} {
		raw, ok := fields[service+"_token"]
		if !ok {
			continue
		}
		var token string
		if json.Unmarshal(raw, &token) != nil || !validMetricsTokenInput(token) {
			jsonAdminErr(w, http.StatusBadRequest, "VALIDATION_FAILED", "Metrics token has an invalid format")
			return
		}
		if token == "xxxxx" {
			continue
		}
		if token == "" {
			var err error
			token, err = config.GenerateMetricsServiceToken()
			if err != nil {
				jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to rotate metrics token")
				return
			}
		}
		secrets[service] = token
		switch service {
		case "prometheus":
			updated.Auth.Tokens.Prometheus = token
		case "grafana":
			updated.Auth.Tokens.Grafana = token
		case "loki":
			updated.Auth.Tokens.Loki = token
		}
	}
	settings := map[string]any{
		"metrics.enabled":                    m.Enabled,
		"metrics.root.enabled":               m.Root.Enabled,
		"metrics.include_system":             m.IncludeSystem,
		"metrics.include_runtime":            m.IncludeRuntime,
		"metrics.auth.allow_unauthenticated": m.Auth.AllowUnauthenticated,
		"metrics.loki.enabled":               m.Loki.Enabled, "metrics.loki.url": m.Loki.URL, "metrics.loki.tenant": m.Loki.Tenant,
		"metrics.loki.environment": m.Loki.Environment, "metrics.loki.debug": m.Loki.Debug,
	}
	for key, value := range secretInputs {
		if value == "" {
			if err := config.RemoveSecretValue(h.configDir, key); err != nil {
				jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to update Loki credentials")
				return
			}
		} else if err := config.SetSecretValue(h.configDir, key, value); err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to update Loki credentials")
			return
		}
	}
	if err := config.SetDropInValues(h.configDir, "metrics.yml", settings); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to save metrics settings")
		return
	}
	for service, token := range secrets {
		secretKey := "metrics." + service + ".token"
		if service == "loki" {
			secretKey = "metrics.loki.token.pull"
		}
		if err := config.SetSecretValue(h.configDir, secretKey, token); err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to save metrics token")
			return
		}
	}
	h.cfg.Server.Metrics = updated
	h.scheduleServerRestart()
	h.recordAudit(r, adminActorID(r), "config.updated", "metrics", "metrics settings updated")
	jsonAdminOK(w, map[string]bool{"saved": true})
}

func validateLokiAdminCredentials(configDir string, changes map[string]string) error {
	values := map[string]string{"metrics.loki.token.push": "", "metrics.loki.username": "", "metrics.loki.password": ""}
	for key := range values {
		value, found, err := config.GetSecretValue(configDir, key)
		if err != nil {
			return err
		}
		if found {
			values[key] = value
		}
	}
	for key, value := range changes {
		values[key] = value
	}
	bearer := values["metrics.loki.token.push"] != ""
	username, password := values["metrics.loki.username"] != "", values["metrics.loki.password"] != ""
	if bearer && (username || password) || username != password {
		return fmt.Errorf("incompatible Loki credentials")
	}
	return nil
}
