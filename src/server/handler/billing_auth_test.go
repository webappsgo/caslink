package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/caslink/src/server/service"
)

func TestBillingUserEndpointsRequireAuthentication(t *testing.T) {
	h := &UserHandler{}
	h.SetBillingService(new(service.BillingService))
	endpoints := map[string]struct {
		handler  func(http.ResponseWriter, *http.Request)
		status   int
		location string
	}{
		"billing page":             {h.BillingPage, http.StatusUnauthorized, ""},
		"payment setup form":       {h.BillingPaymentMethodSetupForm, http.StatusUnauthorized, ""},
		"payment delete form":      {h.BillingPaymentMethodDeleteForm, http.StatusUnauthorized, ""},
		"account form":             {h.BillingAccountForm, http.StatusUnauthorized, ""},
		"subscribe form":           {h.BillingSubscribeForm, http.StatusUnauthorized, ""},
		"subscription change form": {h.BillingSubscriptionPlanChangeForm, http.StatusUnauthorized, ""},
		"cancel form":              {h.BillingCancelForm, http.StatusUnauthorized, ""},
		"account API":              {h.APIUserBillingAccount, http.StatusUnauthorized, ""},
		"account export API":       {h.APIUserBillingAccountExport, http.StatusUnauthorized, ""},
		"subscriptions API":        {h.APIUserBillingSubscriptions, http.StatusUnauthorized, ""},
		"cancel API":               {h.APIUserBillingCancel, http.StatusUnauthorized, ""},
		"resume API":               {h.APIUserBillingResume, http.StatusUnauthorized, ""},
		"subscription API":         {h.APIUserBillingSubscription, http.StatusUnauthorized, ""},
		"invoices API":             {h.APIUserBillingInvoices, http.StatusUnauthorized, ""},
		"usage API":                {h.APIUserBillingUsage, http.StatusUnauthorized, ""},
		"payment methods API":      {h.APIUserBillingPaymentMethods, http.StatusUnauthorized, ""},
		"payment setup API":        {h.APIUserBillingPaymentMethodSetup, http.StatusUnauthorized, ""},
		"payment delete API":       {h.APIUserBillingPaymentMethodDelete, http.StatusUnauthorized, ""},
		"invoice API":              {h.APIUserBillingInvoice, http.StatusUnauthorized, ""},
		"invoice page":             {h.BillingInvoicePage, http.StatusSeeOther, "/login"},
		"invoice export API":       {h.APIUserBillingInvoiceExport, http.StatusUnauthorized, ""},
	}
	for name, endpoint := range endpoints {
		t.Run(name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			response := httptest.NewRecorder()
			endpoint.handler(response, request)
			if response.Code != endpoint.status {
				t.Fatalf("status = %d, want %d; body: %s", response.Code, endpoint.status, response.Body.String())
			}
			if got := response.Header().Get("Location"); got != endpoint.location {
				t.Fatalf("Location = %q, want %q", got, endpoint.location)
			}
		})
	}
}
