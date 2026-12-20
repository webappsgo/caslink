package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/config"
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

func TestAPIAdminMetricsConfiguresRemoteLokiAndStoresCredentialsAsSecrets(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	body := `{"loki_enabled":true,"loki_url":"https://logs.example.test/loki/api/v1/push","loki_tenant":"tenant-a","loki_environment":"production","loki_push_token":"external-token"}`
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/metrics", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APIAdminMetrics(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("metrics PATCH status=%d body=%s", response.Code, response.Body.String())
	}
	if !h.cfg.Server.Metrics.Loki.Enabled || h.cfg.Server.Metrics.Loki.URL != "https://logs.example.test/loki/api/v1/push" || h.cfg.Server.Metrics.Loki.Tenant != "tenant-a" {
		t.Fatalf("Loki configuration = %+v", h.cfg.Server.Metrics.Loki)
	}
	secret, found, err := config.GetSecretValue(h.configDir, "metrics.loki.token.push")
	if err != nil || !found || secret != "external-token" {
		t.Fatalf("Loki push secret = %q, found=%t, err=%v", secret, found, err)
	}
	if strings.Contains(response.Body.String(), "external-token") {
		t.Fatal("metrics response exposed the Loki push token")
	}
}

func TestAPIAdminMetricsRejectsInvalidLokiPushURL(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/metrics", strings.NewReader(`{"loki_enabled":true,"loki_url":"https://logs.example.test/"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APIAdminMetrics(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "VALIDATION_FAILED") {
		t.Fatalf("invalid Loki URL status=%d body=%s", response.Code, response.Body.String())
	}
}
