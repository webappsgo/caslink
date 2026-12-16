package handler

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/server/service"
)

func TestBillingPageRequiresAdminAndRendersConfiguredDashboard(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	billing, err := service.NewBillingService(st, bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatalf("create billing service: %v", err)
	}
	h.SetBillingService(billing)

	unauthorized := httptest.NewRecorder()
	h.BillingPage(unauthorized, httptest.NewRequest(http.MethodGet, "/server/admin/billing", nil))
	if unauthorized.Code != http.StatusFound {
		t.Fatalf("unauthenticated billing page status=%d, want %d", unauthorized.Code, http.StatusFound)
	}

	cookie := seedAdminSession(t, h, auth)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/billing", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.BillingPage(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("authenticated billing page status=%d body=%s", response.Code, response.Body.String())
	}
	for _, expected := range []string{"Billing", "Plans", "Providers", "Invoices", "Tax rules"} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("billing dashboard does not contain %q", expected)
		}
	}
}

func TestAdminBillingPlanAPICreatesListsUpdatesAndDeactivates(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	billing, err := service.NewBillingService(st, bytes.Repeat([]byte{8}, 32))
	if err != nil {
		t.Fatal(err)
	}
	h.SetBillingService(billing)

	create := httptest.NewRecorder()
	h.AdminBillingPlans(create, httptest.NewRequest(http.MethodPost, "/server/admin/billing/plans", strings.NewReader(`{"name":"Standard","currency":"USD","monthly_minor":1200,"active":true}`)))
	if create.Code != http.StatusOK || !strings.Contains(compactJSONForTest(t, create.Body.String()), `"name":"Standard"`) {
		t.Fatalf("create plan status=%d body=%s", create.Code, create.Body.String())
	}
	plans, err := billing.ListPlans(t.Context(), false)
	if err != nil || len(plans) != 1 {
		t.Fatalf("created plans = %+v, %v", plans, err)
	}
	list := httptest.NewRecorder()
	h.AdminBillingPlans(list, httptest.NewRequest(http.MethodGet, "/server/admin/billing/plans", nil))
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), plans[0].ID) {
		t.Fatalf("list plans status=%d body=%s", list.Code, list.Body.String())
	}
	updateBody := strings.NewReader(`{"name":"Renamed","currency":"USD","monthly_minor":1500,"visibility":"public","active":true}`)
	updateRequest := httptest.NewRequest(http.MethodPut, "/server/admin/billing/plans/"+plans[0].ID, updateBody)
	updateCtx := chi.NewRouteContext()
	updateCtx.URLParams.Add("plan_id", plans[0].ID)
	updateRequest = updateRequest.WithContext(context.WithValue(updateRequest.Context(), chi.RouteCtxKey, updateCtx))
	updated := httptest.NewRecorder()
	h.AdminBillingPlan(updated, updateRequest)
	if updated.Code != http.StatusOK || !strings.Contains(compactJSONForTest(t, updated.Body.String()), `"updated":true`) {
		t.Fatalf("update plan status=%d body=%s", updated.Code, updated.Body.String())
	}
	deleteRequest := httptest.NewRequest(http.MethodDelete, "/server/admin/billing/plans/"+plans[0].ID, nil)
	deleteCtx := chi.NewRouteContext()
	deleteCtx.URLParams.Add("plan_id", plans[0].ID)
	deleteRequest = deleteRequest.WithContext(context.WithValue(deleteRequest.Context(), chi.RouteCtxKey, deleteCtx))
	deleted := httptest.NewRecorder()
	h.AdminBillingPlan(deleted, deleteRequest)
	if deleted.Code != http.StatusOK || !strings.Contains(compactJSONForTest(t, deleted.Body.String()), `"deactivated":true`) {
		t.Fatalf("deactivate plan status=%d body=%s", deleted.Code, deleted.Body.String())
	}
	active, err := billing.ListPlans(t.Context(), false)
	if err != nil || len(active) != 0 {
		t.Fatalf("active plans after deactivation = %+v, %v", active, err)
	}
}

func TestAdminBillingReadAPIsReturnTheirCollections(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	billing, err := service.NewBillingService(st, bytes.Repeat([]byte{6}, 32))
	if err != nil {
		t.Fatal(err)
	}
	h.SetBillingService(billing)
	checks := []struct {
		name string
		run  func(http.ResponseWriter, *http.Request)
	}{
		{"plans", h.AdminBillingPlans},
		{"providers", h.AdminBillingProviders},
		{"audit", h.AdminBillingAudit},
		{"invoices", h.AdminBillingInvoices},
		{"tax rates", h.AdminBillingTaxRates},
		{"webhooks", h.AdminBillingWebhooks},
		{"accounts", h.AdminBillingAccounts},
		{"credit notes", h.AdminBillingCreditNotes},
		{"reports", h.AdminBillingReports},
		{"unknown attempts", h.AdminBillingUnknownAttempts},
	}
	for _, check := range checks {
		t.Run(check.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/server/admin/billing?limit=50", nil)
			response := httptest.NewRecorder()
			check.run(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("GET status=%d body=%s", response.Code, response.Body.String())
			}
			if !strings.Contains(compactJSONForTest(t, response.Body.String()), `"ok":true`) {
				t.Fatalf("response is not a success envelope: %s", response.Body.String())
			}
		})
	}
}
