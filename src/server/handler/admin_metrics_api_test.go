package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAPIAdminMetricsMasksTokensAndRejectsUnknownSettings(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	h.cfg.Server.Metrics.Auth.Tokens.Prometheus = "mtr_secret"
	get := httptest.NewRecorder()
	h.APIAdminMetrics(get, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/metrics", nil))
	if get.Code != http.StatusOK || strings.Contains(get.Body.String(), "mtr_secret") || !strings.Contains(get.Body.String(), `"prometheus": true`) {
		t.Fatalf("metrics GET status=%d body=%s", get.Code, get.Body.String())
	}
	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/metrics", strings.NewReader(`{"unknown":true}`))
	patch.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APIAdminMetrics(response, patch)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "UNKNOWN_SETTING") {
		t.Fatalf("unknown metrics setting status=%d body=%s", response.Code, response.Body.String())
	}
}
