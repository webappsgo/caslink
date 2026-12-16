package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/server/service"
)

func billingAccountRouteRequest(method, accountID string, body []byte, user *service.User) *http.Request {
	r := withUser(httptest.NewRequest(method, "/api/v1/billing/accounts/"+accountID, bytes.NewReader(body)), user)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("account_id", accountID)
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
}

func TestOrganizationBillingAccountRequiresActualOwner(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	owner := seedUser(t, auth, "billingowner", "billingowner@example.test")
	member := seedUser(t, auth, "billingmember", "billingmember@example.test")
	admin := seedUser(t, auth, "billingorgadmin", "billingorgadmin@example.test")
	orgs := service.NewOrgService(st)
	org, err := orgs.CreateOrganization(context.Background(), owner.ID, "Billing Org", "billing-org")
	if err != nil {
		t.Fatal(err)
	}
	if err := orgs.AddMemberByUserID(context.Background(), org.ID, member.ID, "member"); err != nil {
		t.Fatal(err)
	}
	if err := orgs.AddMemberByUserID(context.Background(), org.ID, admin.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	billing, err := service.NewBillingService(st, bytes.Repeat([]byte{4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	h.SetBillingService(billing)
	h.SetOrgService(orgs)
	account, err := billing.EnsureAccount(context.Background(), "org", org.ID, "Original Org Name", "billing@org.example", "USD")
	if err != nil {
		t.Fatal(err)
	}

	for _, nonOwner := range []*service.User{member, admin} {
		for _, method := range []string{http.MethodGet, http.MethodPatch} {
			body := []byte(`{"legal_name":"Unauthorized Change","email":"billing@org.example","currency":"USD"}`)
			request := billingAccountRouteRequest(method, account.ID, body, nonOwner)
			response := httptest.NewRecorder()
			h.APIUserBillingAccount(response, request)
			if response.Code != http.StatusNotFound {
				t.Errorf("non-owner role %q %s organization billing returned %d, want 404", nonOwner.Username, method, response.Code)
			}
		}
	}

	get := httptest.NewRecorder()
	h.APIUserBillingAccount(get, billingAccountRouteRequest(http.MethodGet, account.ID, nil, owner))
	if get.Code != http.StatusOK {
		t.Fatalf("owner GET returned %d: %s", get.Code, get.Body.String())
	}
	patch := httptest.NewRecorder()
	h.APIUserBillingAccount(patch, billingAccountRouteRequest(http.MethodPatch, account.ID, []byte(`{"legal_name":"Updated Org Name","email":"billing@org.example","currency":"USD"}`), owner))
	if patch.Code != http.StatusOK {
		t.Fatalf("owner PATCH returned %d: %s", patch.Code, patch.Body.String())
	}
	updated, err := billing.GetAccountByID(context.Background(), account.ID)
	if err != nil || updated.Name != "Updated Org Name" {
		t.Fatalf("owner update persisted account=%+v err=%v", updated, err)
	}
}

func TestUserBillingProfileAndOwnerExport(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	owner := seedUser(t, auth, "billingprofile", "profile@example.test")
	other := seedUser(t, auth, "billingother", "other@example.test")
	billing, err := service.NewBillingService(st, bytes.Repeat([]byte{5}, 32))
	if err != nil {
		t.Fatal(err)
	}
	h.SetBillingService(billing)
	create := withUser(httptest.NewRequest(http.MethodPost, "/api/v1/billing/accounts", bytes.NewBufferString(`{"legal_name":"Profile LLC","email":"billing@example.test","currency":"USD","locale":"en","address":{"country":"US","region":"CA","line1":"1 Main Street","city":"Example","postal_code":"90000"},"tax_id":"12-3456789"}`)), owner)
	created := httptest.NewRecorder()
	h.APIUserBillingAccount(created, create)
	if created.Code != http.StatusCreated {
		t.Fatalf("create account status=%d body=%s", created.Code, created.Body.String())
	}
	var createdEnvelope struct {
		Data service.BillingAccount `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createdEnvelope); err != nil {
		t.Fatal(err)
	}
	account := createdEnvelope.Data
	if account.ID == "" || account.OwnerType != "user" || account.OwnerID != owner.ID {
		t.Fatalf("created account = %+v, %v", account, err)
	}
	if account.TaxIDVerified {
		t.Fatal("customer supplied tax ID marked itself verified")
	}
	foreign := httptest.NewRecorder()
	h.APIUserBillingAccount(foreign, billingAccountRouteRequest(http.MethodGet, account.ID, nil, other))
	if foreign.Code != http.StatusNotFound {
		t.Fatalf("foreign account lookup status=%d body=%s", foreign.Code, foreign.Body.String())
	}
	patch := httptest.NewRecorder()
	h.APIUserBillingAccount(patch, billingAccountRouteRequest(http.MethodPatch, account.ID, []byte(`{"legal_name":"Updated LLC","email":"billing@example.test","currency":"USD","locale":"fr","address":{"country":"US","region":"NY","line1":"2 Main Street","city":"Example","postal_code":"10000"},"tax_id":"98-7654321"}`), owner))
	if patch.Code != http.StatusOK {
		t.Fatalf("profile patch status=%d body=%s", patch.Code, patch.Body.String())
	}
	updated, err := billing.GetAccountByID(t.Context(), account.ID)
	if err != nil || updated.Name != "Updated LLC" || updated.Locale != "fr" || updated.TaxIDVerified {
		t.Fatalf("patched profile = %+v, %v", updated, err)
	}
	for _, format := range []string{"json", "csv"} {
		t.Run("export "+format, func(t *testing.T) {
			request := billingAccountRouteRequest(http.MethodGet, account.ID, nil, owner)
			request.URL.RawQuery = "format=" + format
			response := httptest.NewRecorder()
			h.APIUserBillingAccountExport(response, request)
			if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Disposition"), "."+format+`"`) {
				t.Fatalf("export status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
			}
		})
	}
	plan, err := billing.CreatePlan(t.Context(), service.BillingPlan{Name: "Standard", Currency: "USD", Monthly: 1200, Active: true})
	if err != nil {
		t.Fatal(err)
	}
	createSubscription := billingAccountRouteRequest(http.MethodPost, account.ID, []byte(`{"plan_id":"`+plan.ID+`","cycle":"monthly"}`), owner)
	createSubscription.Header.Set("Idempotency-Key", "handler-subscription-create")
	createdSubscription := httptest.NewRecorder()
	h.APIUserBillingSubscriptions(createdSubscription, createSubscription)
	if createdSubscription.Code != http.StatusCreated {
		t.Fatalf("create subscription status=%d body=%s", createdSubscription.Code, createdSubscription.Body.String())
	}
	var subscriptionEnvelope struct {
		Data struct {
			Subscription service.BillingSubscription `json:"subscription"`
		} `json:"data"`
	}
	if err := json.Unmarshal(createdSubscription.Body.Bytes(), &subscriptionEnvelope); err != nil || subscriptionEnvelope.Data.Subscription.ID == "" {
		t.Fatalf("created subscription response = %s, %v", createdSubscription.Body.String(), err)
	}
	subscription := subscriptionEnvelope.Data.Subscription
	subscriptionRequestWithBody := func(method, body string) *http.Request {
		request := withUser(httptest.NewRequest(method, "/api/v1/billing/subscriptions/"+subscription.ID, strings.NewReader(body)), owner)
		route := chi.NewRouteContext()
		route.URLParams.Add("subscription_id", subscription.ID)
		return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, route))
	}
	subscriptionRequest := func(method string) *http.Request { return subscriptionRequestWithBody(method, "") }
	list := httptest.NewRecorder()
	h.APIUserBillingSubscriptions(list, billingAccountRouteRequest(http.MethodGet, account.ID, nil, owner))
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), subscription.ID) {
		t.Fatalf("list subscriptions status=%d body=%s", list.Code, list.Body.String())
	}
	read := httptest.NewRecorder()
	h.APIUserBillingSubscription(read, subscriptionRequest(http.MethodGet))
	if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), subscription.ID) {
		t.Fatalf("read subscription status=%d body=%s", read.Code, read.Body.String())
	}
	if err := billing.TransitionSubscription(t.Context(), subscription.ID, "ACTIVE", "payment_succeeded", "handler-subscription-active"); err != nil {
		t.Fatal(err)
	}
	cancel := subscriptionRequest(http.MethodPost)
	cancel.Header.Set("Idempotency-Key", "handler-subscription-cancel")
	cancelResponse := httptest.NewRecorder()
	h.APIUserBillingCancel(cancelResponse, cancel)
	if cancelResponse.Code != http.StatusOK {
		t.Fatalf("cancel subscription status=%d body=%s", cancelResponse.Code, cancelResponse.Body.String())
	}
	resume := subscriptionRequest(http.MethodPost)
	resume.Header.Set("Idempotency-Key", "handler-subscription-resume")
	resumeResponse := httptest.NewRecorder()
	h.APIUserBillingResume(resumeResponse, resume)
	if resumeResponse.Code != http.StatusOK {
		t.Fatalf("resume subscription status=%d body=%s", resumeResponse.Code, resumeResponse.Body.String())
	}
	upgrade, err := billing.CreatePlan(t.Context(), service.BillingPlan{Name: "Upgrade", Currency: "USD", Monthly: 2400, Active: true})
	if err != nil {
		t.Fatal(err)
	}
	planChange := subscriptionRequestWithBody(http.MethodPatch, `{"plan_id":"`+upgrade.ID+`","effective":"immediate"}`)
	planChange.Header.Set("Idempotency-Key", "handler-subscription-upgrade")
	planChangeResponse := httptest.NewRecorder()
	h.APIUserBillingSubscription(planChangeResponse, planChange)
	if planChangeResponse.Code != http.StatusOK || !strings.Contains(planChangeResponse.Body.String(), upgrade.ID) {
		t.Fatalf("immediate plan change status=%d body=%s", planChangeResponse.Code, planChangeResponse.Body.String())
	}
	invoices := httptest.NewRecorder()
	h.APIUserBillingInvoices(invoices, billingAccountRouteRequest(http.MethodGet, account.ID, nil, owner))
	if invoices.Code != http.StatusOK || !strings.Contains(invoices.Body.String(), "invoices") {
		t.Fatalf("list invoices status=%d body=%s", invoices.Code, invoices.Body.String())
	}
	usage := httptest.NewRecorder()
	h.APIUserBillingUsage(usage, billingAccountRouteRequest(http.MethodGet, account.ID, nil, owner))
	if usage.Code != http.StatusOK || !strings.Contains(usage.Body.String(), "usage") {
		t.Fatalf("list usage status=%d body=%s", usage.Code, usage.Body.String())
	}
}
