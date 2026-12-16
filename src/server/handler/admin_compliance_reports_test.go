package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestAPIComplianceReportCreatesAndReturnsSnapshot(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	h.cfg.Server.Compliance.GDPR = true
	create := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/compliance/report", strings.NewReader(`{"standard":"gdpr"}`))
	create.Header.Set("Content-Type", "application/json")
	created := httptest.NewRecorder()
	h.APIComplianceReport(created, create)
	if created.Code != http.StatusAccepted {
		t.Fatalf("create status = %d, want 202: %s", created.Code, created.Body.String())
	}
	var response struct {
		Data struct {
			ReportID string `json:"report_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if response.Data.ReportID == "" {
		t.Fatal("report ID is empty")
	}
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("report_id", response.Data.ReportID)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/compliance/report/"+response.Data.ReportID, nil)
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	result := httptest.NewRecorder()
	h.APIComplianceReport(result, request)
	if result.Code != http.StatusOK || !json.Valid(result.Body.Bytes()) {
		t.Fatalf("get status = %d, snapshot valid = %t: %s", result.Code, json.Valid(result.Body.Bytes()), result.Body.String())
	}
}

func TestAPIComplianceReportRejectsUnknownStandard(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/compliance/report", strings.NewReader(`{"standard":"unknown"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APIComplianceReport(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422: %s", response.Code, response.Body.String())
	}
}
