package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/webappsgo/caslink/src/config"
)

type rateLimitAPIClass struct {
	Requests int `json:"requests"`
	Window   int `json:"window"`
}

type rateLimitAPIAuthFailures struct {
	Requests       int `json:"requests"`
	Window         int `json:"window"`
	PrefixRequests int `json:"prefix_requests"`
	GlobalRequests int `json:"global_requests"`
}

type rateLimitAPIAuth struct {
	Login         rateLimitAPIClass `json:"login"`
	PasswordReset rateLimitAPIClass `json:"password_reset"`
	Registration  rateLimitAPIClass `json:"registration"`
}

type rateLimitAPI struct {
	Read         rateLimitAPIClass        `json:"read"`
	Write        rateLimitAPIClass        `json:"write"`
	Health       rateLimitAPIClass        `json:"health"`
	Strict       rateLimitAPIClass        `json:"strict"`
	AuthFailures rateLimitAPIAuthFailures `json:"auth_failures"`
	FileUpload   rateLimitAPIClass        `json:"file_upload"`
	GlobalBurst  int                      `json:"global_burst"`
	Auth         rateLimitAPIAuth         `json:"auth"`
}

func rateLimitAPIFromConfig(policy config.RateLimitConfig) rateLimitAPI {
	return rateLimitAPI{
		Read: rateLimitAPIClass(policy.Read), Write: rateLimitAPIClass(policy.Write),
		Health: rateLimitAPIClass(policy.Health), Strict: rateLimitAPIClass(policy.Strict),
		AuthFailures: rateLimitAPIAuthFailures{Requests: policy.AuthFailures.Requests, Window: policy.AuthFailures.Window,
			PrefixRequests: policy.AuthFailures.PrefixRequests, GlobalRequests: policy.AuthFailures.GlobalRequests},
		FileUpload: rateLimitAPIClass(policy.FileUpload), GlobalBurst: policy.GlobalBurst,
		Auth: rateLimitAPIAuth{Login: rateLimitAPIClass(policy.Auth.Login), PasswordReset: rateLimitAPIClass(policy.Auth.PasswordReset), Registration: rateLimitAPIClass(policy.Auth.Registration)},
	}
}

func (h *AdminHandler) APIServerRateLimits(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		jsonAdminOK(w, rateLimitAPIFromConfig(h.cfg.Server.RateLimit))
		return
	}
	if r.Method != http.MethodPatch {
		jsonAdminErr(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	var raw json.RawMessage
	if err := decoder.Decode(&raw); err != nil {
		status, code, message := http.StatusUnprocessableEntity, "INVALID_REQUEST", "Rate limit fields must contain valid values"
		var syntaxErr *json.SyntaxError
		if errors.As(err, &syntaxErr) || errors.Is(err, io.EOF) {
			status, code, message = http.StatusBadRequest, "INVALID_JSON", "Request body must be valid JSON"
		}
		jsonAdminErr(w, status, code, message)
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Request body must contain one JSON object")
		return
	}
	if len(raw) == 0 || raw[0] != '{' {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Request body must be a JSON object")
		return
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil || rateLimitJSONHasNull(fields) {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_REQUEST", "Rate limit fields must contain valid values")
		return
	}
	input := rateLimitAPIFromConfig(h.cfg.Server.RateLimit)
	strictDecoder := json.NewDecoder(strings.NewReader(string(raw)))
	strictDecoder.DisallowUnknownFields()
	if err := strictDecoder.Decode(&input); err != nil {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_REQUEST", "Rate limit fields must contain valid values")
		return
	}
	policy := config.RateLimitConfig{
		Read: config.RateLimitClass(input.Read), Write: config.RateLimitClass(input.Write),
		Health: config.RateLimitClass(input.Health), Strict: config.RateLimitClass(input.Strict),
		AuthFailures: config.RateLimitAuthFailureConfig{Requests: input.AuthFailures.Requests, Window: input.AuthFailures.Window,
			PrefixRequests: input.AuthFailures.PrefixRequests, GlobalRequests: input.AuthFailures.GlobalRequests},
		FileUpload: config.RateLimitClass(input.FileUpload), GlobalBurst: input.GlobalBurst,
		Auth: config.RateLimitAuthConfig{Login: config.RateLimitClass(input.Auth.Login), PasswordReset: config.RateLimitClass(input.Auth.PasswordReset), Registration: config.RateLimitClass(input.Auth.Registration)},
	}
	values := make(map[string]any)
	for path, value := range rateLimitPolicyPointers(&policy) {
		maximum := config.MaxRateLimitRequests
		if len(path) >= len(".window") && path[len(path)-len(".window"):] == ".window" {
			maximum = config.MaxRateLimitWindow
		}
		if *value < 1 || *value > maximum {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_REQUEST", "Rate limit values are outside the supported range")
			return
		}
		values["server.rate_limit."+path] = *value
	}
	if policy.GlobalBurst < 1 || policy.GlobalBurst > config.MaxRateLimitRequests {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_REQUEST", "Rate limit values are outside the supported range")
		return
	}
	values["server.rate_limit.global_burst"] = policy.GlobalBurst
	if err := config.SetDropInValues(h.configDir, "security.yml", values); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "CONFIG_SAVE_FAILED", "Unable to save rate limit settings")
		return
	}
	h.cfg.Server.RateLimit = policy
	if h.updateRateLimit != nil {
		h.updateRateLimit(policy)
	}
	if admin := adminActorID(r); admin != nil {
		h.recordAudit(r, admin, "configuration.rate_limit_updated", "server.rate_limit", "endpoint-class rate limits updated")
	}
	jsonAdminOK(w, rateLimitAPIFromConfig(policy))
}

func rateLimitJSONHasNull(value any) bool {
	switch typed := value.(type) {
	case nil:
		return true
	case map[string]any:
		for _, child := range typed {
			if rateLimitJSONHasNull(child) {
				return true
			}
		}
	case []any:
		for _, child := range typed {
			if rateLimitJSONHasNull(child) {
				return true
			}
		}
	}
	return false
}
