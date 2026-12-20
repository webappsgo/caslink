package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
)

type securitySettingSpec struct {
	path string
	kind string
	min  int64
	max  int64
}

var securitySettingSpecs = func() map[string]securitySettingSpec {
	specs := map[string]securitySettingSpec{
		"server.admin_path":        {path: "server.admin_path", kind: "admin_path"},
		"web.cors":                 {path: "web.cors", kind: "string"},
		"web.csp.enabled":          {path: "web.csp.enabled", kind: "bool"},
		"web.hsts.enabled":         {path: "web.hsts.enabled", kind: "bool"},
		"web.hsts.max_age_seconds": {path: "web.hsts.max_age_seconds", kind: "integer", min: 0},
		"security.account_lockout.soft_lock_attempts":      {path: "security.account_lockout.soft_lock_attempts", kind: "integer", min: 1, max: config.MaxRateLimitRequests},
		"security.account_lockout.soft_lock_window":        {path: "security.account_lockout.soft_lock_window", kind: "duration", min: 1},
		"security.account_lockout.soft_lock_duration":      {path: "security.account_lockout.soft_lock_duration", kind: "duration", min: 1},
		"security.account_lockout.hard_lock_attempts":      {path: "security.account_lockout.hard_lock_attempts", kind: "integer", min: 1, max: config.MaxRateLimitRequests},
		"security.account_lockout.hard_lock_window":        {path: "security.account_lockout.hard_lock_window", kind: "duration", min: 1},
		"security.account_lockout.hard_lock_duration":      {path: "security.account_lockout.hard_lock_duration", kind: "duration", min: 1},
		"security.account_lockout.permanent_lock_attempts": {path: "security.account_lockout.permanent_lock_attempts", kind: "integer", min: 1, max: config.MaxRateLimitRequests},
		"security.account_lockout.permanent_lock_window":   {path: "security.account_lockout.permanent_lock_window", kind: "duration", min: 1},
		"security.ip_block.enabled":                        {path: "security.ip_block.enabled", kind: "bool"},
		"security.ip_block.escalation":                     {path: "security.ip_block.escalation", kind: "bool"},
		"security.ip_block.first_duration":                 {path: "security.ip_block.first_duration", kind: "duration", min: 1},
		"security.ip_block.max_duration":                   {path: "security.ip_block.max_duration", kind: "duration", min: 1},
	}
	for _, class := range []string{"read", "write", "health", "strict", "auth_failures", "file_upload"} {
		specs["limit."+class+".requests"] = securitySettingSpec{path: "limit." + class + ".requests", kind: "integer", min: 1, max: config.MaxRateLimitRequests}
		specs["limit."+class+".window"] = securitySettingSpec{path: "limit." + class + ".window", kind: "integer", min: 1, max: config.MaxRateLimitWindow}
	}
	for _, key := range []string{"limit.auth_failures.prefix_requests", "limit.auth_failures.global_requests", "limit.global_burst"} {
		specs[key] = securitySettingSpec{path: key, kind: "integer", min: 1, max: config.MaxRateLimitRequests}
	}
	return specs
}()

func (h *AdminHandler) AdminSecuritySettingsAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		settings, err := h.securitySettingsValues()
		if err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "CONFIG_READ_FAILED", "Unable to read security settings")
			return
		}
		jsonAdminOK(w, map[string]any{"settings": settings})
	case http.MethodPatch:
		h.patchAdminSecuritySettings(w, r)
	default:
		jsonAdminErr(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
	}
}

func (h *AdminHandler) securitySettingsValues() (map[string]any, error) {
	values := map[string]any{
		"server.admin_path":                   h.cfg.Server.AdminPath,
		"limit.read.requests":                 h.cfg.RateLimit.Read.Requests,
		"limit.read.window":                   h.cfg.RateLimit.Read.Window,
		"limit.write.requests":                h.cfg.RateLimit.Write.Requests,
		"limit.write.window":                  h.cfg.RateLimit.Write.Window,
		"limit.health.requests":               h.cfg.RateLimit.Health.Requests,
		"limit.health.window":                 h.cfg.RateLimit.Health.Window,
		"limit.strict.requests":               h.cfg.RateLimit.Strict.Requests,
		"limit.strict.window":                 h.cfg.RateLimit.Strict.Window,
		"limit.auth_failures.requests":        h.cfg.RateLimit.AuthFailures.Requests,
		"limit.auth_failures.window":          h.cfg.RateLimit.AuthFailures.Window,
		"limit.auth_failures.prefix_requests": h.cfg.RateLimit.AuthFailures.PrefixRequests,
		"limit.auth_failures.global_requests": h.cfg.RateLimit.AuthFailures.GlobalRequests,
		"limit.file_upload.requests":          h.cfg.RateLimit.FileUpload.Requests,
		"limit.file_upload.window":            h.cfg.RateLimit.FileUpload.Window,
		"limit.global_burst":                  h.cfg.RateLimit.GlobalBurst,
		"web.cors":                            h.cfg.Web.CORS,
		"web.csp.enabled":                     h.cfg.Web.CSP.Enabled,
		"web.hsts.enabled":                    h.cfg.Web.HSTS.Enabled,
		"web.hsts.max_age_seconds":            h.cfg.Web.HSTS.MaxAgeSeconds,
		"security.ip_block.enabled":           true,
		"security.ip_block.escalation":        true,
		"security.ip_block.first_duration":    "1h",
		"security.ip_block.max_duration":      "168h",
	}
	lock := h.cfg.Server.Security.AccountLockout
	if lock.SoftLockAttempts == 0 {
		lock = config.AccountLockoutConfig{SoftLockAttempts: 5, SoftLockWindow: "15m", SoftLockDuration: "15m", HardLockAttempts: 10, HardLockWindow: "1h", HardLockDuration: "1h", PermanentLockAttempts: 15, PermanentLockWindow: "24h"}
	}
	values["security.account_lockout.soft_lock_attempts"] = lock.SoftLockAttempts
	values["security.account_lockout.soft_lock_window"] = lock.SoftLockWindow
	values["security.account_lockout.soft_lock_duration"] = lock.SoftLockDuration
	values["security.account_lockout.hard_lock_attempts"] = lock.HardLockAttempts
	values["security.account_lockout.hard_lock_window"] = lock.HardLockWindow
	values["security.account_lockout.hard_lock_duration"] = lock.HardLockDuration
	values["security.account_lockout.permanent_lock_attempts"] = lock.PermanentLockAttempts
	values["security.account_lockout.permanent_lock_window"] = lock.PermanentLockWindow
	for key := range values {
		if stored, ok, err := h.store.GetConfigValue(key); err != nil {
			return nil, err
		} else if ok {
			if parsed, err := securityStoredValue(key, stored); err == nil {
				values[key] = parsed
			} else {
				return nil, err
			}
		}
		if spec := securitySettingSpecs[key]; spec.kind == "duration" {
			if duration, ok := values[key].(string); ok {
				if parsed, err := time.ParseDuration(duration); err == nil {
					values[key] = int64(parsed / time.Second)
				}
			}
		}
	}
	return nestSecuritySettings(values), nil
}

func securityStoredValue(key, value string) (any, error) {
	spec := securitySettingSpecs[key]
	switch spec.kind {
	case "bool":
		return config.ParseBool(value, false)
	case "integer":
		return strconv.Atoi(value)
	case "duration":
		duration, err := time.ParseDuration(value)
		if err != nil {
			return nil, err
		}
		return int64(duration / time.Second), nil
	default:
		return value, nil
	}
}

func nestSecuritySettings(flat map[string]any) map[string]any {
	root := make(map[string]any)
	for path, value := range flat {
		parts := strings.Split(path, ".")
		current := root
		for _, part := range parts[:len(parts)-1] {
			child, ok := current[part].(map[string]any)
			if !ok {
				child = make(map[string]any)
				current[part] = child
			}
			current = child
		}
		current[parts[len(parts)-1]] = value
	}
	return root
}

func flattenSecuritySettings(value any, prefix string, out map[string]json.RawMessage) error {
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(encoded, &object) != nil || object == nil {
		return fmt.Errorf("settings must be nested objects")
	}
	for key, raw := range object {
		if strings.TrimSpace(key) == "" || strings.Contains(key, ".") {
			return fmt.Errorf("invalid setting name")
		}
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		var child map[string]json.RawMessage
		if json.Unmarshal(raw, &child) == nil && child != nil {
			if err := flattenSecuritySettings(child, path, out); err != nil {
				return err
			}
			continue
		}
		out[path] = raw
	}
	return nil
}

func (h *AdminHandler) patchAdminSecuritySettings(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	decoder := json.NewDecoder(r.Body)
	var body map[string]json.RawMessage
	if err := decoder.Decode(&body); err != nil || body == nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Request body must be one JSON object")
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Request body must contain one JSON object")
		return
	}
	flatRaw := make(map[string]json.RawMessage)
	for section, raw := range body {
		var nested map[string]json.RawMessage
		if err := json.Unmarshal(raw, &nested); err != nil || nested == nil {
			jsonAdminErr(w, http.StatusBadRequest, "UNKNOWN_FIELD", "Settings must be nested by configuration section")
			return
		}
		if err := flattenSecuritySettings(nested, section, flatRaw); err != nil {
			jsonAdminErr(w, http.StatusBadRequest, "UNKNOWN_FIELD", "Unknown security setting")
			return
		}
	}
	if len(flatRaw) == 0 {
		jsonAdminErr(w, http.StatusBadRequest, "UNKNOWN_FIELD", "At least one security setting is required")
		return
	}
	values := make(map[string]any, len(flatRaw))
	for key, raw := range flatRaw {
		spec, ok := securitySettingSpecs[key]
		if !ok {
			jsonAdminErr(w, http.StatusBadRequest, "UNKNOWN_FIELD", "Unknown security setting")
			return
		}
		value, err := parseSecuritySetting(raw, spec)
		if err != nil {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_SETTING", "Invalid value for "+key)
			return
		}
		values[key] = value
	}
	if path, ok := values["server.admin_path"].(string); ok {
		if err := config.ValidateAdminPath(path); err != nil {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_SETTING", "Invalid server.admin_path")
			return
		}
	}
	if cors, ok := values["web.cors"].(string); ok && !validCORSSetting(cors) {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_SETTING", "Invalid web.cors")
		return
	}
	if err := config.SetConfigValues(h.configDir, values); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "CONFIG_SAVE_FAILED", "Unable to save security settings")
		return
	}
	adminPathChanged := false
	admin := h.getAdminFromSession(r)
	actor := "api"
	if admin != nil {
		actor = admin.Username
	}
	for key, value := range values {
		if err := h.store.SetConfigValue(key, fmt.Sprint(value), actor); err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "CONFIG_SAVE_FAILED", "Unable to save security settings")
			return
		}
		if key == "server.admin_path" {
			adminPathChanged = true
		}
	}
	h.applySecuritySettings(values)
	if adminPathChanged {
		h.markRestartSettings("server.admin_path")
	}
	settings, err := h.securitySettingsValues()
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "CONFIG_READ_FAILED", "Unable to read updated security settings")
		return
	}
	jsonAdminOK(w, map[string]any{"settings": settings})
	if adminPathChanged {
		h.scheduleServerRestart()
	}
}

func parseSecuritySetting(raw json.RawMessage, spec securitySettingSpec) (any, error) {
	switch spec.kind {
	case "bool":
		var value bool
		err := json.Unmarshal(raw, &value)
		return value, err
	case "integer", "duration":
		var number json.Number
		if err := json.Unmarshal(raw, &number); err != nil {
			return nil, err
		}
		seconds, err := number.Int64()
		if err != nil || seconds < spec.min || (spec.max > 0 && seconds > spec.max) {
			return nil, fmt.Errorf("out of range")
		}
		if spec.kind == "duration" {
			if seconds > int64((1<<63-1)/int64(time.Second)) {
				return nil, fmt.Errorf("duration is too large")
			}
			return (time.Duration(seconds) * time.Second).String(), nil
		}
		return seconds, nil
	case "string", "admin_path":
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return nil, err
		}
		return strings.TrimSpace(value), nil
	default:
		return nil, fmt.Errorf("unsupported type")
	}
}

func validCORSSetting(value string) bool {
	if value == "" || value == "*" {
		return true
	}
	for _, origin := range strings.Split(value, ",") {
		origin = strings.TrimSpace(origin)
		if origin == "" || origin == "*" || origin == "fqdn" || origin == "remote" {
			continue
		}
		parsed, err := url.Parse(origin)
		if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return false
		}
	}
	return true
}

func (h *AdminHandler) applySecuritySettings(values map[string]any) {
	policy := h.cfg.RateLimit
	ratelimit := false
	for key, value := range values {
		if strings.HasPrefix(key, "limit.") {
			if key == "limit.global_burst" {
				if number, ok := value.(int64); ok {
					policy.GlobalBurst = int(number)
					ratelimit = true
				}
				continue
			}
			if pointer, ok := rateLimitPolicyPointers(&policy)[strings.TrimPrefix(key, "limit.")]; ok {
				if number, ok := value.(int64); ok {
					*pointer = int(number)
					ratelimit = true
				}
			}
			continue
		}
		switch key {
		case "server.admin_path":
			h.cfg.Server.AdminPath = value.(string)
		case "web.cors":
			h.cfg.Web.CORS = value.(string)
		case "web.csp.enabled":
			h.cfg.Web.CSP.Enabled = value.(bool)
		case "web.hsts.enabled":
			h.cfg.Web.HSTS.Enabled = value.(bool)
		case "web.hsts.max_age_seconds":
			h.cfg.Web.HSTS.MaxAgeSeconds = int(value.(int64))
		}
	}
	if ratelimit {
		h.cfg.RateLimit = policy
		if h.updateRateLimit != nil {
			h.updateRateLimit(policy)
		}
	}
	lock := h.cfg.Server.Security.AccountLockout
	if lock.SoftLockAttempts == 0 {
		lock = config.AccountLockoutConfig{SoftLockAttempts: 5, SoftLockWindow: "15m", SoftLockDuration: "15m", HardLockAttempts: 10, HardLockWindow: "1h", HardLockDuration: "1h", PermanentLockAttempts: 15, PermanentLockWindow: "24h"}
	}
	for key, value := range values {
		switch key {
		case "security.account_lockout.soft_lock_attempts":
			lock.SoftLockAttempts = int(value.(int64))
		case "security.account_lockout.soft_lock_window":
			lock.SoftLockWindow = value.(string)
		case "security.account_lockout.soft_lock_duration":
			lock.SoftLockDuration = value.(string)
		case "security.account_lockout.hard_lock_attempts":
			lock.HardLockAttempts = int(value.(int64))
		case "security.account_lockout.hard_lock_window":
			lock.HardLockWindow = value.(string)
		case "security.account_lockout.hard_lock_duration":
			lock.HardLockDuration = value.(string)
		case "security.account_lockout.permanent_lock_attempts":
			lock.PermanentLockAttempts = int(value.(int64))
		case "security.account_lockout.permanent_lock_window":
			lock.PermanentLockWindow = value.(string)
		}
	}
	h.cfg.Server.Security.AccountLockout = lock
	policyLockout := service.DefaultAccountLockoutPolicy()
	policyLockout.SoftAttempts, policyLockout.HardAttempts, policyLockout.PermanentAttempts = lock.SoftLockAttempts, lock.HardLockAttempts, lock.PermanentLockAttempts
	policyLockout.SoftWindow, _ = time.ParseDuration(lock.SoftLockWindow)
	policyLockout.SoftDuration, _ = time.ParseDuration(lock.SoftLockDuration)
	policyLockout.HardWindow, _ = time.ParseDuration(lock.HardLockWindow)
	policyLockout.HardDuration, _ = time.ParseDuration(lock.HardLockDuration)
	policyLockout.PermanentWindow, _ = time.ParseDuration(lock.PermanentLockWindow)
	h.authService.SetAccountLockoutPolicy(policyLockout)
}
