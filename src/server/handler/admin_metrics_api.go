package handler

import (
	"encoding/json"
	"net/http"

	"github.com/webappsgo/caslink/src/config"
)

func (h *AdminHandler) APIAdminMetrics(w http.ResponseWriter, r *http.Request) {
	if h.cfg == nil || h.configDir == "" {
		jsonAdminErr(w, http.StatusServiceUnavailable, "CONFIG_UNAVAILABLE", "Metrics settings are unavailable")
		return
	}
	switch r.Method {
	case http.MethodGet:
		m := h.cfg.Server.Metrics
		w.Header().Set("Cache-Control", "no-store")
		jsonAdminOK(w, map[string]any{
			"enabled": m.Enabled, "root_enabled": m.Root.Enabled,
			"include_system": m.IncludeSystem, "include_runtime": m.IncludeRuntime,
			"allow_unauthenticated": m.Auth.AllowUnauthenticated,
			"tokens":                map[string]bool{"prometheus": m.Auth.Tokens.Prometheus != "", "grafana": m.Auth.Tokens.Grafana != "", "loki": m.Auth.Tokens.Loki != ""},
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
	allowed := map[string]bool{"enabled": true, "root_enabled": true, "include_system": true, "include_runtime": true, "allow_unauthenticated": true, "prometheus_token": true, "grafana_token": true, "loki_token": true}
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
