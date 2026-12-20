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

type rateLimitAPI struct {
	Read         rateLimitAPIClass        `json:"read"`
	Write        rateLimitAPIClass        `json:"write"`
	Health       rateLimitAPIClass        `json:"health"`
	Strict       rateLimitAPIClass        `json:"strict"`
	AuthFailures rateLimitAPIAuthFailures `json:"auth_failures"`
	FileUpload   rateLimitAPIClass        `json:"file_upload"`
	GlobalBurst  int                      `json:"global_burst"`
}

func rateLimitAPIFromConfig(policy config.RateLimitConfig) rateLimitAPI {
	return rateLimitAPI{
		Read: rateLimitAPIClass(policy.Read), Write: rateLimitAPIClass(policy.Write),
		Health: rateLimitAPIClass(policy.Health), Strict: rateLimitAPIClass(policy.Strict),
		AuthFailures: rateLimitAPIAuthFailures{Requests: policy.AuthFailures.Requests, Window: policy.AuthFailures.Window,
			PrefixRequests: policy.AuthFailures.PrefixRequests, GlobalRequests: policy.AuthFailures.GlobalRequests},
		FileUpload: rateLimitAPIClass(policy.FileUpload), GlobalBurst: policy.GlobalBurst,
	}
}

func (h *AdminHandler) APIServerRateLimits(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		jsonAdminOK(w, map[string]any{"limit": rateLimitAPIFromConfig(h.cfg.RateLimit)})
		return
	}
	if r.Method != http.MethodPatch {
		jsonAdminErr(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.UseNumber()
	var body map[string]json.RawMessage
	if err := decoder.Decode(&body); err != nil {
		status, code := http.StatusUnprocessableEntity, "INVALID_REQUEST"
		var syntaxErr *json.SyntaxError
		if errors.As(err, &syntaxErr) || errors.Is(err, io.EOF) {
			status, code = http.StatusBadRequest, "INVALID_JSON"
		}
		jsonAdminErr(w, status, code, "Request body must be valid JSON")
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Request body must contain one JSON object")
		return
	}
	if len(body) != 1 || body["limit"] == nil {
		jsonAdminErr(w, http.StatusBadRequest, "UNKNOWN_FIELD", "Request must contain only the limit object")
		return
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body["limit"], &fields); err != nil || fields == nil {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_REQUEST", "Limit settings must be an object")
		return
	}
	policy := h.cfg.RateLimit
	pointers := rateLimitPolicyPointers(&policy)
	values := make(map[string]any, len(fields)*2)
	for class, raw := range fields {
		if class == "global_burst" {
			var number json.Number
			if err := json.Unmarshal(raw, &number); err != nil {
				jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_REQUEST", "Rate limit values must be integers")
				return
			}
			parsed, err := number.Int64()
			if err != nil || parsed < 1 || parsed > config.MaxRateLimitRequests {
				jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_REQUEST", "Rate limit values are outside the supported range")
				return
			}
			policy.GlobalBurst = int(parsed)
			values["limit.global_burst"] = int(parsed)
			continue
		}
		if class != "read" && class != "write" && class != "health" && class != "strict" && class != "auth_failures" && class != "file_upload" {
			jsonAdminErr(w, http.StatusBadRequest, "UNKNOWN_FIELD", "Unknown rate limit field")
			return
		}
		var members map[string]json.RawMessage
		if err := json.Unmarshal(raw, &members); err != nil || members == nil {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_REQUEST", "Each limit class must be an object")
			return
		}
		for field, value := range members {
			key := class + "." + field
			if _, ok := pointers[key]; !ok {
				jsonAdminErr(w, http.StatusBadRequest, "UNKNOWN_FIELD", "Unknown rate limit field")
				return
			}
			var number json.Number
			if err := json.Unmarshal(value, &number); err != nil {
				jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_REQUEST", "Rate limit values must be integers")
				return
			}
			parsed, err := number.Int64()
			maximum := config.MaxRateLimitRequests
			if strings.HasSuffix(key, ".window") {
				maximum = config.MaxRateLimitWindow
			}
			if err != nil || parsed < 1 || parsed > int64(maximum) {
				jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_REQUEST", "Rate limit values are outside the supported range")
				return
			}
			*pointers[key] = int(parsed)
			values["limit."+key] = int(parsed)
		}
	}
	if len(values) == 0 {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_REQUEST", "At least one rate limit setting is required")
		return
	}
	if err := config.SetDropInValues(h.configDir, "security.yml", values); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "CONFIG_SAVE_FAILED", "Unable to save rate limit settings")
		return
	}
	h.cfg.RateLimit = policy
	if h.updateRateLimit != nil {
		h.updateRateLimit(policy)
	}
	if admin := adminActorID(r); admin != nil {
		h.recordAudit(r, admin, "configuration.rate_limit_updated", "limit", "endpoint-class rate limits updated")
	}
	jsonAdminOK(w, map[string]any{"limit": rateLimitAPIFromConfig(policy)})
}
