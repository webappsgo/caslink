package handler

import (
	"context"
	"crypto/rand"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

type billingPlanView struct {
	Plan           service.BillingPlan
	IdempotencyKey string
}
type billingSubscriptionView struct {
	Subscription   service.BillingSubscription
	IdempotencyKey string
}
type billingPageData struct {
	tmpl.Data
	APIBase            string
	Account            *service.BillingAccount
	Plans              []billingPlanView
	Invoices           []service.BillingInvoiceSummary
	Subscriptions      []billingSubscriptionView
	PaymentMethods     []service.BillingPaymentMethod
	StripeSetupEnabled bool
	Usage              []service.BillingUsageSummary
}

func (h *UserHandler) authorizedBillingAccount(ctx context.Context, user *service.User, accountID string) (service.BillingAccount, error) {
	var account service.BillingAccount
	var err error
	if accountID == "" {
		account, err = h.billingService.AccountForOwner(ctx, "user", user.ID)
	} else {
		account, err = h.billingService.GetAccountByID(ctx, accountID)
	}
	if err != nil {
		return account, err
	}
	switch account.OwnerType {
	case "user":
		if account.OwnerID != user.ID {
			return service.BillingAccount{}, service.ErrBillingNotFound
		}
	case "org":
		if h.orgService == nil {
			return service.BillingAccount{}, service.ErrBillingNotFound
		}
		org, orgErr := h.orgService.GetOrganizationByID(ctx, account.OwnerID)
		if orgErr != nil {
			return service.BillingAccount{}, service.ErrBillingNotFound
		}
		member, role, memberErr := h.orgService.IsMember(ctx, account.OwnerID, user.ID)
		if memberErr != nil {
			return service.BillingAccount{}, memberErr
		}
		if !member || role != "owner" || org.OwnerID != user.ID {
			return service.BillingAccount{}, service.ErrBillingNotFound
		}
	default:
		return service.BillingAccount{}, service.ErrBillingNotFound
	}
	return account, nil
}

func (h *UserHandler) ensureBillingOwnerAccount(ctx context.Context, user *service.User, ownerType string, ownerID int64, name, email, currency string) (service.BillingAccount, error) {
	ownerType = strings.ToLower(strings.TrimSpace(ownerType))
	if ownerType == "" {
		ownerType = "user"
	}
	switch ownerType {
	case "user":
		if ownerID != 0 && ownerID != user.ID {
			return service.BillingAccount{}, service.ErrBillingNotFound
		}
		ownerID = user.ID
	case "org":
		if ownerID < 1 || h.orgService == nil {
			return service.BillingAccount{}, service.ErrBillingNotFound
		}
		org, err := h.orgService.GetOrganizationByID(ctx, ownerID)
		if err != nil {
			return service.BillingAccount{}, service.ErrBillingNotFound
		}
		member, role, err := h.orgService.IsMember(ctx, ownerID, user.ID)
		if err != nil {
			return service.BillingAccount{}, err
		}
		if !member || role != "owner" || org.OwnerID != user.ID {
			return service.BillingAccount{}, service.ErrBillingNotFound
		}
	default:
		return service.BillingAccount{}, service.ErrBillingInvalid
	}
	return h.billingService.EnsureAccount(ctx, ownerType, ownerID, name, email, currency)
}

func randomBillingIdempotencyKey() (string, error) {
	var bytes [24]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes[:]), nil
}

func billingReturnURL(r *http.Request, cfg *config.ServerConfig, invoiceID string) string {
	if cfg == nil {
		return ""
	}
	scheme := config.RequestProto(r)
	authority := config.RequestAuthorityConfigured(r, cfg, cfg.Server.EffectivePortForProto(scheme))
	if authority == "" {
		return ""
	}
	origin := scheme + "://" + authority
	prefix := strings.TrimRight(config.RequestBaseURL(r, cfg.Server.BaseURL), "/")
	return origin + prefix + "/users/billing?invoice_id=" + url.QueryEscape(invoiceID)
}

// BillingPage renders the authenticated customer's billing profile and history.
func (h *UserHandler) BillingPage(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "billing.handler.unauthorized"), http.StatusUnauthorized)
		return
	}
	if h.billingService == nil {
		http.Error(w, i18n.Tr(r, "billing.handler.unavailable"), http.StatusServiceUnavailable)
		return
	}
	data := billingPageData{Data: h.userPageData(r, "Billing", user), APIBase: h.cfg.Server.APIBasePath()}
	account, err := h.billingService.AccountForOwner(r.Context(), "user", user.ID)
	if err == nil {
		data.Account = &account
		data.Invoices, err = h.billingService.ListAccountInvoices(r.Context(), account.ID, 100)
		if err != nil {
			http.Error(w, i18n.Tr(r, "billing.handler.load_invoices_failed"), http.StatusInternalServerError)
			return
		}
		data.PaymentMethods, err = h.billingService.ListPaymentMethods(r.Context(), account.ID)
		if err != nil {
			http.Error(w, i18n.Tr(r, "billing.handler.load_payment_methods_failed"), http.StatusInternalServerError)
			return
		}
		data.Usage, err = h.billingService.ListAccountUsage(r.Context(), account.ID)
		if err != nil {
			http.Error(w, i18n.Tr(r, "billing.handler.load_usage_failed"), http.StatusInternalServerError)
			return
		}
		subscriptions, listErr := h.billingService.ListAccountSubscriptions(r.Context(), account.ID)
		if listErr != nil {
			http.Error(w, i18n.Tr(r, "billing.handler.load_subscriptions_failed"), http.StatusInternalServerError)
			return
		}
		for _, sub := range subscriptions {
			key, keyErr := randomBillingIdempotencyKey()
			if keyErr != nil {
				http.Error(w, i18n.Tr(r, "billing.handler.prepare_page_failed"), http.StatusInternalServerError)
				return
			}
			data.Subscriptions = append(data.Subscriptions, billingSubscriptionView{sub, key})
		}
	} else if !errors.Is(err, service.ErrBillingNotFound) {
		http.Error(w, i18n.Tr(r, "billing.handler.load_profile_failed"), http.StatusInternalServerError)
		return
	}
	plans, err := h.billingService.ListPlans(r.Context(), false)
	if err != nil {
		http.Error(w, i18n.Tr(r, "billing.handler.load_plans_failed"), http.StatusInternalServerError)
		return
	}
	for _, plan := range plans {
		key, keyErr := randomBillingIdempotencyKey()
		if keyErr != nil {
			http.Error(w, i18n.Tr(r, "billing.handler.prepare_page_failed"), http.StatusInternalServerError)
			return
		}
		data.Plans = append(data.Plans, billingPlanView{plan, key})
	}
	providers, err := h.billingService.ListProviders(r.Context())
	if err != nil {
		http.Error(w, i18n.Tr(r, "billing.handler.load_providers_failed"), http.StatusInternalServerError)
		return
	}
	for _, provider := range providers {
		if provider.ID == "stripe" && provider.Enabled && provider.State == "ACTIVE" && provider.Capabilities.PaymentMethods {
			data.StripeSetupEnabled = true
		}
	}
	h.renderer.Render(w, "template/user/billing.tmpl", data)
}

func (h *UserHandler) BillingPaymentMethodSetupForm(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "billing.handler.unauthorized"), http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "billing.handler.invalid_form"), http.StatusBadRequest)
		return
	}
	account, err := h.billingService.AccountForOwner(r.Context(), "user", user.ID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	key, err := randomBillingIdempotencyKey()
	if err != nil {
		http.Error(w, i18n.Tr(r, "billing.handler.prepare_page_failed"), http.StatusInternalServerError)
		return
	}
	returnURL := strings.TrimSuffix(billingReturnURL(r, h.cfg, ""), "?invoice_id=") + "?setup=complete&session_id={CHECKOUT_SESSION_ID}"
	checkout, err := h.billingService.CreatePaymentMethodSetup(r.Context(), account.ID, returnURL, key)
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	http.Redirect(w, r, checkout.RedirectURL, http.StatusSeeOther)
}

func (h *UserHandler) BillingPaymentMethodDeleteForm(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "billing.handler.unauthorized"), http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "billing.handler.invalid_form"), http.StatusBadRequest)
		return
	}
	account, err := h.billingService.AccountForOwner(r.Context(), "user", user.ID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := h.billingService.DeletePaymentMethod(r.Context(), account.ID, chi.URLParam(r, "method_id")); err != nil {
		http.Error(w, i18n.Tr(r, "billing.handler.payment_method_delete_failed"), http.StatusConflict)
		return
	}
	http.Redirect(w, r, "/users/billing?payment_method_deleted=1", http.StatusSeeOther)
}

func (h *UserHandler) BillingAccountForm(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "billing.handler.unauthorized"), http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "billing.handler.invalid_form"), http.StatusBadRequest)
		return
	}
	account, err := h.billingService.AccountForOwner(r.Context(), "user", user.ID)
	if errors.Is(err, service.ErrBillingNotFound) {
		account, err = h.billingService.EnsureAccount(r.Context(), "user", user.ID, r.FormValue("legal_name"), r.FormValue("email"), r.FormValue("currency"))
	}
	if err == nil {
		account.Name, account.Email, account.Currency = r.FormValue("legal_name"), r.FormValue("email"), r.FormValue("currency")
		account.Locale = r.FormValue("locale")
		account.Address = billingAddressFromForm(r)
		account.TaxID = r.FormValue("tax_id")
		err = h.billingService.UpdateAccount(r.Context(), account)
	}
	if err != nil {
		http.Error(w, i18n.Tr(r, "billing.handler.profile_save_failed"), http.StatusUnprocessableEntity)
		return
	}
	http.Redirect(w, r, "/users/billing?saved=1", http.StatusSeeOther)
}

func billingAddressFromForm(r *http.Request) service.BillingAddress {
	return service.BillingAddress{Line1: r.FormValue("address_line1"), Line2: r.FormValue("address_line2"), City: r.FormValue("address_city"), Region: r.FormValue("address_region"), PostalCode: r.FormValue("address_postal_code"), Country: r.FormValue("address_country")}
}

func (h *UserHandler) BillingSubscribeForm(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "billing.handler.unauthorized"), http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "billing.handler.invalid_form"), http.StatusBadRequest)
		return
	}
	account, err := h.billingService.AccountForOwner(r.Context(), "user", user.ID)
	if err != nil {
		http.Redirect(w, r, "/users/billing?profile_required=1", http.StatusSeeOther)
		return
	}
	idem := strings.TrimSpace(r.FormValue("idempotency_key"))
	if idem == "" {
		http.Error(w, i18n.Tr(r, "billing.handler.idempotency_key_required"), http.StatusBadRequest)
		return
	}
	subscription, err := h.billingService.CreateSubscription(r.Context(), account.ID, r.FormValue("plan_id"), r.FormValue("cycle"), idem)
	if err != nil {
		http.Error(w, i18n.Tr(r, "billing.handler.subscription_create_failed"), http.StatusUnprocessableEntity)
		return
	}
	if subscription.State == "PENDING_ACTIVATION" {
		invoiceID, invoiceErr := h.billingService.SubscriptionInvoiceID(r.Context(), account.ID, subscription.ID)
		if invoiceErr == nil {
			checkout, _, checkoutErr := h.billingService.CreateCheckout(r.Context(), account.ID, invoiceID, billingReturnURL(r, h.cfg, invoiceID), idem, "user", strconv.FormatInt(user.ID, 10), realClientIP(r))
			if checkoutErr == nil {
				http.Redirect(w, r, checkout.RedirectURL, http.StatusSeeOther)
				return
			}
		}
	}
	http.Redirect(w, r, "/users/billing?subscription_created=1", http.StatusSeeOther)
}

func (h *UserHandler) BillingSubscriptionPlanChangeForm(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "billing.handler.unauthorized"), http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "billing.handler.invalid_form"), http.StatusBadRequest)
		return
	}
	id := chi.URLParam(r, "subscription_id")
	accountID, err := h.billingService.SubscriptionAccountID(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	account, err := h.authorizedBillingAccount(r.Context(), user, accountID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	idem := strings.TrimSpace(r.FormValue("idempotency_key"))
	if idem == "" {
		http.Error(w, i18n.Tr(r, "billing.handler.idempotency_key_required"), http.StatusBadRequest)
		return
	}
	changed, err := h.billingService.ChangeSubscriptionPlan(r.Context(), id, service.SubscriptionPlanChange{
		PlanID:           r.FormValue("plan_id"),
		Effective:        r.FormValue("effective"),
		ConfirmDowngrade: r.FormValue("confirm_downgrade") == "on",
	}, strconv.FormatInt(user.ID, 10), realClientIP(r), idem)
	if err != nil {
		http.Error(w, i18n.Tr(r, "billing.handler.subscription_plan_change_failed"), http.StatusUnprocessableEntity)
		return
	}
	if strings.EqualFold(strings.TrimSpace(r.FormValue("effective")), "immediate") && changed.PlanID == strings.TrimSpace(r.FormValue("plan_id")) {
		if invoiceID, invoiceErr := h.billingService.SubscriptionPlanChangeInvoiceID(r.Context(), account.ID, id, changed.PlanID, changed.Cycle); invoiceErr == nil {
			if checkout, _, checkoutErr := h.billingService.CreateCheckout(r.Context(), account.ID, invoiceID, billingReturnURL(r, h.cfg, invoiceID), idem+":plan-change", "user", strconv.FormatInt(user.ID, 10), realClientIP(r)); checkoutErr == nil {
				http.Redirect(w, r, checkout.RedirectURL, http.StatusSeeOther)
				return
			}
		}
	}
	http.Redirect(w, r, "/users/billing?subscription_updated=1&account="+url.QueryEscape(account.ID), http.StatusSeeOther)
}

func (h *UserHandler) BillingCancelForm(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "billing.handler.unauthorized"), http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "billing.handler.invalid_form"), http.StatusBadRequest)
		return
	}
	account, err := h.billingService.AccountForOwner(r.Context(), "user", user.ID)
	if err != nil {
		http.Error(w, i18n.Tr(r, "billing.handler.account_not_found"), http.StatusNotFound)
		return
	}
	id := chi.URLParam(r, "subscription_id")
	if _, err := h.billingService.GetAccountSubscription(r.Context(), account.ID, id); err != nil {
		http.Error(w, i18n.Tr(r, "billing.handler.subscription_not_found"), http.StatusNotFound)
		return
	}
	if err := h.billingService.RequestSubscriptionCancellation(r.Context(), id, false, false, r.FormValue("idempotency_key")); err != nil {
		http.Error(w, i18n.Tr(r, "billing.handler.subscription_cancel_failed"), http.StatusConflict)
		return
	}
	http.Redirect(w, r, "/users/billing?cancellation_scheduled=1", http.StatusSeeOther)
}

func (h *AdminHandler) AdminBillingPlans(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "BILLING_UNAVAILABLE", i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	if r.Method == http.MethodGet {
		plans, err := h.billingService.ListPlans(r.Context(), true)
		if err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "BILLING_READ_FAILED", i18n.Tr(r, "billing.handler.load_plans_failed"))
			return
		}
		jsonAdminOK(w, map[string]any{"plans": plans})
		return
	}
	var plan service.BillingPlan
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&plan) != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "billing.handler.invalid_plan_data"))
		return
	}
	created, err := h.billingService.CreatePlan(r.Context(), plan)
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	jsonAdminOK(w, map[string]any{"plan": created})
}

func (h *AdminHandler) AdminBillingPlan(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "BILLING_UNAVAILABLE", i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	id := chi.URLParam(r, "plan_id")
	if r.Method == http.MethodDelete {
		if err := h.billingService.DeactivatePlan(r.Context(), id); err != nil {
			billingAdminError(w, r, err)
			return
		}
		jsonAdminOK(w, map[string]any{"deactivated": true})
		return
	}
	var plan service.BillingPlan
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&plan) != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "billing.handler.invalid_plan_data"))
		return
	}
	plan.ID = id
	if err := h.billingService.UpdatePlan(r.Context(), plan); err != nil {
		billingAdminError(w, r, err)
		return
	}
	jsonAdminOK(w, map[string]any{"updated": true})
}

func (h *AdminHandler) AdminBillingProviders(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "BILLING_UNAVAILABLE", i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	providers, err := h.billingService.ListProviders(r.Context())
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "BILLING_READ_FAILED", i18n.Tr(r, "billing.handler.load_providers_failed"))
		return
	}
	jsonAdminOK(w, map[string]any{"providers": providers})
}

func (h *AdminHandler) AdminBillingProvider(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "BILLING_UNAVAILABLE", i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	id := chi.URLParam(r, "provider_id")
	var input struct {
		Enabled  bool `json:"enabled"`
		TestMode bool `json:"test_mode"`
		Priority int  `json:"priority"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&input) != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "billing.handler.invalid_provider_settings_data"))
		return
	}
	admin := h.getAdminFromSession(r)
	actorID := "api"
	if admin != nil {
		actorID = strconv.FormatInt(admin.ID, 10)
	}
	if err := h.billingService.ConfigureProvider(r.Context(), id, input.Enabled, input.TestMode, input.Priority, "admin", actorID, realClientIP(r)); err != nil {
		billingAdminError(w, r, err)
		return
	}
	jsonAdminOK(w, map[string]any{"updated": true})
}

func (h *AdminHandler) AdminBillingProviderCredentials(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "BILLING_UNAVAILABLE", i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	var input struct {
		Credentials map[string]string `json:"credentials"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&input) != nil || len(input.Credentials) == 0 {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "billing.handler.provider_credentials_required"))
		return
	}
	admin := h.getAdminFromSession(r)
	actorID := "api"
	if admin != nil {
		actorID = strconv.FormatInt(admin.ID, 10)
	}
	if err := h.billingService.SaveProviderCredentials(r.Context(), chi.URLParam(r, "provider_id"), input.Credentials, "admin", actorID, realClientIP(r)); err != nil {
		billingAdminError(w, r, err)
		return
	}
	jsonAdminOK(w, map[string]any{"saved": true, "credentials": "write-only"})
}

func (h *AdminHandler) AdminBillingProviderTest(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "BILLING_UNAVAILABLE", i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	admin := h.getAdminFromSession(r)
	actorID := "api"
	if admin != nil {
		actorID = strconv.FormatInt(admin.ID, 10)
	}
	if err := h.billingService.TestProvider(r.Context(), chi.URLParam(r, "provider_id"), "admin", actorID, realClientIP(r)); err != nil {
		billingAdminError(w, r, err)
		return
	}
	jsonAdminOK(w, map[string]any{"tested": true})
}

func (h *AdminHandler) AdminBillingAudit(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "BILLING_UNAVAILABLE", i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	rows, err := h.billingService.ListAudit(r.Context(), limit)
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "BILLING_READ_FAILED", i18n.Tr(r, "billing.handler.load_audit_events_failed"))
		return
	}
	jsonAdminOK(w, map[string]any{"events": rows})
}

func (h *AdminHandler) AdminBillingInvoices(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "BILLING_UNAVAILABLE", i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	if r.Method == http.MethodGet {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		items, err := h.billingService.ListInvoices(r.Context(), limit)
		if err != nil {
			billingAdminError(w, r, err)
			return
		}
		jsonAdminOK(w, map[string]any{"invoices": items})
		return
	}
	var input struct {
		AccountID      string                       `json:"account_id"`
		SubscriptionID string                       `json:"subscription_id"`
		Prefix         string                       `json:"prefix"`
		Currency       string                       `json:"currency"`
		DueAt          int64                        `json:"due_at"`
		Items          []service.BillingInvoiceItem `json:"items"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&input) != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "billing.handler.invalid_invoice_data"))
		return
	}
	actorID := "api"
	if admin := h.getAdminFromSession(r); admin != nil {
		actorID = strconv.FormatInt(admin.ID, 10)
	}
	invoice, err := h.billingService.CreateInvoice(r.Context(), input.AccountID, input.SubscriptionID, input.Prefix, input.Currency, input.DueAt, input.Items, "admin", actorID)
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	jsonAdminOK(w, map[string]any{"invoice": invoice})
}

func (h *AdminHandler) AdminBillingManualPayment(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "BILLING_UNAVAILABLE", i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	var input struct {
		AmountMinor int64  `json:"amount_minor"`
		Currency    string `json:"currency"`
		Reference   string `json:"reference"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&input) != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "billing.handler.invalid_payment_data"))
		return
	}
	actorID := "api"
	if admin := h.getAdminFromSession(r); admin != nil {
		actorID = strconv.FormatInt(admin.ID, 10)
	}
	if err := h.billingService.RecordManualPayment(r.Context(), chi.URLParam(r, "invoice_id"), input.AmountMinor, input.Currency, input.Reference, "admin", actorID, realClientIP(r)); err != nil {
		billingAdminError(w, r, err)
		return
	}
	jsonAdminOK(w, map[string]bool{"recorded": true})
}

func (h *AdminHandler) AdminBillingTaxRates(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "BILLING_UNAVAILABLE", i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	if r.Method == http.MethodGet {
		items, err := h.billingService.ListTaxRates(r.Context())
		if err != nil {
			billingAdminError(w, r, err)
			return
		}
		defaultRate, err := h.billingService.DefaultTaxRate(r.Context())
		if err != nil {
			billingAdminError(w, r, err)
			return
		}
		jsonAdminOK(w, map[string]any{"tax_rates": items, "default_rate_bps": defaultRate})
		return
	}
	var input struct {
		service.BillingTaxRate
		DefaultRateBPS *int64 `json:"default_rate_bps"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&input) != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "billing.handler.invalid_tax_rate"))
		return
	}
	actorID := "api"
	if admin := h.getAdminFromSession(r); admin != nil {
		actorID = strconv.FormatInt(admin.ID, 10)
	}
	if input.DefaultRateBPS != nil {
		if err := h.billingService.SetDefaultTaxRateBy(r.Context(), *input.DefaultRateBPS, "admin", actorID, realClientIP(r)); err != nil {
			billingAdminError(w, r, err)
			return
		}
		jsonAdminOK(w, map[string]bool{"updated": true})
		return
	}
	if err := h.billingService.SetTaxRateBy(r.Context(), input.Country, input.Region, input.ServiceType, input.RateBPS, input.ReverseCharge, input.ValidFrom, input.ValidUntil, "admin", actorID, realClientIP(r)); err != nil {
		billingAdminError(w, r, err)
		return
	}
	jsonAdminOK(w, map[string]bool{"created": true})
}

func (h *AdminHandler) AdminBillingWebhooks(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "BILLING_UNAVAILABLE", i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, err := h.billingService.ListWebhookEvents(r.Context(), limit)
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	jsonAdminOK(w, map[string]any{"webhooks": items})
}

func (h *AdminHandler) AdminBillingAccounts(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "BILLING_UNAVAILABLE", i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, err := h.billingService.ListAccounts(r.Context(), limit)
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	jsonAdminOK(w, map[string]any{"accounts": items})
}

func (h *AdminHandler) AdminBillingTaxProviderCredentials(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "BILLING_UNAVAILABLE", i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	var input struct {
		Credentials map[string]string `json:"credentials"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&input) != nil || len(input.Credentials) == 0 {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "billing.handler.tax_credentials_required"))
		return
	}
	actorID := "api"
	if admin := h.getAdminFromSession(r); admin != nil {
		actorID = strconv.FormatInt(admin.ID, 10)
	}
	if err := h.billingService.SaveTaxProviderCredentials(r.Context(), chi.URLParam(r, "provider_id"), input.Credentials, "admin", actorID, realClientIP(r)); err != nil {
		billingAdminError(w, r, err)
		return
	}
	jsonAdminOK(w, map[string]any{"saved": true, "credentials": "write-only"})
}

func (h *AdminHandler) AdminBillingTaxIDVerification(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "BILLING_UNAVAILABLE", i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	actorID := "api"
	if admin := h.getAdminFromSession(r); admin != nil {
		actorID = strconv.FormatInt(admin.ID, 10)
	}
	if err := h.billingService.VerifyAccountTaxID(r.Context(), chi.URLParam(r, "account_id"), "admin", actorID, realClientIP(r)); err != nil {
		billingAdminError(w, r, err)
		return
	}
	jsonAdminOK(w, map[string]bool{"verified": true})
}

func (h *AdminHandler) AdminBillingCreditNotes(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "BILLING_UNAVAILABLE", i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	if r.Method == http.MethodGet {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		items, err := h.billingService.ListCreditNotes(r.Context(), r.URL.Query().Get("account_id"), limit)
		if err != nil {
			billingAdminError(w, r, err)
			return
		}
		jsonAdminOK(w, map[string]any{"credit_notes": items})
		return
	}
	var input struct {
		InvoiceID      string `json:"invoice_id"`
		AmountMinor    int64  `json:"amount_minor"`
		Reason         string `json:"reason"`
		IdempotencyKey string `json:"idempotency_key"`
		Refund         bool   `json:"refund"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&input) != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "billing.handler.invalid_credit_note_request"))
		return
	}
	actorID := "api"
	if admin := h.getAdminFromSession(r); admin != nil {
		actorID = strconv.FormatInt(admin.ID, 10)
	}
	var note service.BillingCreditNote
	var err error
	if input.Refund {
		note, err = h.billingService.RefundInvoice(r.Context(), input.InvoiceID, input.AmountMinor, input.Reason, "admin", actorID, realClientIP(r), input.IdempotencyKey)
	} else {
		note, err = h.billingService.CreateCreditNote(r.Context(), input.InvoiceID, input.AmountMinor, input.Reason, "admin", actorID, realClientIP(r), input.IdempotencyKey)
	}
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	jsonAdminOK(w, map[string]any{"credit_note": note})
}

// AdminBillingReports returns server-derived billing dashboard aggregates.
func (h *AdminHandler) AdminBillingReports(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "BILLING_UNAVAILABLE", i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	report, err := h.billingService.BillingReportSnapshot(r.Context())
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	jsonAdminOK(w, map[string]any{"report": report})
}

// AdminBillingUnknownAttempts lists ambiguous processor outcomes for review.
func (h *AdminHandler) AdminBillingUnknownAttempts(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "BILLING_UNAVAILABLE", i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	if r.Method == http.MethodGet {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		items, err := h.billingService.ListUnknownPaymentAttempts(r.Context(), limit)
		if err != nil {
			billingAdminError(w, r, err)
			return
		}
		jsonAdminOK(w, map[string]any{"attempts": items})
		return
	}
	var input struct {
		Decision string `json:"decision"`
		Evidence string `json:"evidence_reference"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&input) != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "billing.handler.invalid_attempt_resolution"))
		return
	}
	admin := h.getAdminFromSession(r)
	actorType, actorID := "admin", "api"
	if admin != nil {
		actorID = strconv.FormatInt(admin.ID, 10)
	}
	if err := h.billingService.ResolveUnknownPaymentAttempt(r.Context(), chi.URLParam(r, "attempt_id"), input.Decision, input.Evidence, actorType, actorID, realClientIP(r)); err != nil {
		billingAdminError(w, r, err)
		return
	}
	jsonAdminOK(w, map[string]any{"resolved": true})
}

// BillingWebhook accepts provider-signed events without a browser session.
func (h *AdminHandler) BillingWebhook(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		http.Error(w, i18n.Tr(r, "billing.handler.unavailable"), http.StatusServiceUnavailable)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		http.Error(w, i18n.Tr(r, "billing.handler.invalid_webhook_body"), http.StatusRequestEntityTooLarge)
		return
	}
	_, err = h.billingService.AcceptWebhook(r.Context(), chi.URLParam(r, "provider"), body, r.Header)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, service.ErrBillingUnsupported) {
			status = http.StatusNotFound
		}
		if errors.Is(err, service.ErrBillingProvider) {
			status = http.StatusServiceUnavailable
		}
		http.Error(w, i18n.Tr(r, "billing.handler.webhook_rejected"), status)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func billingAdminError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, service.ErrBillingInvalid):
		jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", i18n.Tr(r, "billing.handler.validation_failed"))
	case errors.Is(err, service.ErrBillingNotFound):
		jsonAdminErr(w, http.StatusNotFound, "NOT_FOUND", i18n.Tr(r, "billing.handler.record_not_found"))
	case errors.Is(err, service.ErrBillingConflict):
		jsonAdminErr(w, http.StatusConflict, "CONFLICT", i18n.Tr(r, "billing.handler.state_conflict"))
	case errors.Is(err, service.ErrBillingUnsupported):
		jsonAdminErr(w, http.StatusNotImplemented, "UNSUPPORTED_CAPABILITY", i18n.Tr(r, "billing.handler.unsupported_operation"))
	default:
		jsonAdminErr(w, http.StatusInternalServerError, "BILLING_OPERATION_FAILED", i18n.Tr(r, "billing.handler.operation_failed"))
	}
}

func (h *UserHandler) APIUserBillingAccount(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "billing.handler.authentication_required"))
		return
	}
	if r.Method == http.MethodPost {
		var in struct {
			Name      string                 `json:"legal_name"`
			Email     string                 `json:"email"`
			Currency  string                 `json:"currency"`
			Locale    string                 `json:"locale"`
			OwnerType string                 `json:"owner_type"`
			OwnerID   int64                  `json:"owner_id"`
			Address   service.BillingAddress `json:"address"`
			TaxID     string                 `json:"tax_id"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in) != nil {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "billing.handler.invalid_profile"))
			return
		}
		if in.Currency == "" {
			in.Currency = "USD"
		}
		account, err := h.ensureBillingOwnerAccount(r.Context(), user, in.OwnerType, in.OwnerID, in.Name, in.Email, in.Currency)
		if err != nil {
			billingAdminError(w, r, err)
			return
		}
		account.Address, account.TaxID, account.Locale = in.Address, in.TaxID, in.Locale
		if err := h.billingService.UpdateAccount(r.Context(), account); err != nil {
			billingAdminError(w, r, err)
			return
		}
		respondJSON(w, http.StatusCreated, account)
		return
	}
	requested := chi.URLParam(r, "account_id")
	account, err := h.authorizedBillingAccount(r.Context(), user, requested)
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	if r.Method == http.MethodPatch {
		var in struct {
			Name     string                 `json:"legal_name"`
			Email    string                 `json:"email"`
			Currency string                 `json:"currency"`
			Locale   string                 `json:"locale"`
			Address  service.BillingAddress `json:"address"`
			TaxID    string                 `json:"tax_id"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in) != nil {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "billing.handler.invalid_profile"))
			return
		}
		account.Name, account.Email, account.Currency, account.Locale, account.Address, account.TaxID = in.Name, in.Email, in.Currency, in.Locale, in.Address, in.TaxID
		if err := h.billingService.UpdateAccount(r.Context(), account); err != nil {
			billingAdminError(w, r, err)
			return
		}
		respondJSON(w, http.StatusOK, map[string]bool{"updated": true})
		return
	}
	respondJSON(w, http.StatusOK, account)
}

// APIUserBillingAccountExport provides JSON or portable record-oriented CSV for the authenticated owner.
func (h *UserHandler) APIUserBillingAccountExport(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "billing.handler.authentication_required"))
		return
	}
	account, err := h.authorizedBillingAccount(r.Context(), user, chi.URLParam(r, "account_id"))
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	export, err := h.billingService.ExportBillingAccount(r.Context(), account.ID)
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	filename := "billing-" + strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, account.ID)
	switch strings.ToLower(r.URL.Query().Get("format")) {
	case "", "json":
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s.json\"", filename))
		respondJSON(w, http.StatusOK, export)
	case "csv":
		var body strings.Builder
		writer := csv.NewWriter(&body)
		_ = writer.Write([]string{"record_type", "record_id", "created_at", "details_json"})
		write := func(kind, id string, created int64, value any) error {
			details, marshalErr := json.Marshal(value)
			if marshalErr != nil {
				return marshalErr
			}
			return writer.Write([]string{kind, id, strconv.FormatInt(created, 10), string(details)})
		}
		if err = write("account", account.ID, account.CreatedAt, export.Account); err == nil {
			for _, item := range export.Subscriptions {
				if err = write("subscription", item.ID, item.PeriodStart, item); err != nil {
					break
				}
			}
		}
		if err == nil {
			for _, item := range export.Invoices {
				if err = write("invoice", item.ID, item.IssuedAt, item); err != nil {
					break
				}
			}
		}
		if err == nil {
			for _, item := range export.CreditNotes {
				if err = write("credit_note", item.ID, item.CreatedAt, item); err != nil {
					break
				}
			}
		}
		if err == nil {
			for _, item := range export.PaymentAttempts {
				if err = write("payment_attempt", item.ID, item.CreatedAt, item); err != nil {
					break
				}
			}
		}
		writer.Flush()
		if err == nil {
			err = writer.Error()
		}
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "billing.handler.export_failed"))
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s.csv\"", filename))
		_, _ = w.Write([]byte(body.String()))
	default:
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "billing.handler.choose_json_csv"))
	}
}

func (h *UserHandler) APIUserBillingSubscriptions(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "billing.handler.authentication_required"))
		return
	}
	account, err := h.authorizedBillingAccount(r.Context(), user, chi.URLParam(r, "account_id"))
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	if r.Method == http.MethodGet {
		items, err := h.billingService.ListAccountSubscriptions(r.Context(), account.ID)
		if err != nil {
			billingAdminError(w, r, err)
			return
		}
		respondJSON(w, http.StatusOK, map[string]any{"subscriptions": items})
		return
	}
	var in struct {
		PlanID string `json:"plan_id"`
		Cycle  string `json:"cycle"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&in) != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "billing.handler.invalid_subscription_request"))
		return
	}
	idem := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idem == "" {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "billing.handler.idempotency_key_required"))
		return
	}
	item, err := h.billingService.CreateSubscription(r.Context(), account.ID, in.PlanID, in.Cycle, idem)
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	result := map[string]any{"subscription": item}
	if item.State == "PENDING_ACTIVATION" {
		invoiceID, invoiceErr := h.billingService.SubscriptionInvoiceID(r.Context(), account.ID, item.ID)
		if invoiceErr == nil {
			checkout, providerID, checkoutErr := h.billingService.CreateCheckout(r.Context(), account.ID, invoiceID, billingReturnURL(r, h.cfg, invoiceID), idem, "user", strconv.FormatInt(user.ID, 10), realClientIP(r))
			if checkoutErr == nil {
				result["checkout"] = checkout
				result["provider_id"] = providerID
			}
		}
	}
	respondJSON(w, http.StatusCreated, result)
}

func (h *UserHandler) APIUserBillingCancel(w http.ResponseWriter, r *http.Request) {
	h.userBillingSubscriptionAction(w, r, true)
}

func (h *UserHandler) APIUserBillingResume(w http.ResponseWriter, r *http.Request) {
	h.userBillingSubscriptionAction(w, r, false)
}

// APIUserBillingSubscription exposes the authenticated user's subscription.
// Deletion follows the same default period-end cancellation contract as the
// dedicated cancel action. PATCH applies or queues an authorized plan change.
func (h *UserHandler) APIUserBillingSubscription(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "billing.handler.authentication_required"))
		return
	}
	accountID, err := h.billingService.SubscriptionAccountID(r.Context(), chi.URLParam(r, "subscription_id"))
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	account, err := h.authorizedBillingAccount(r.Context(), user, accountID)
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	id := chi.URLParam(r, "subscription_id")
	item, err := h.billingService.GetAccountSubscription(r.Context(), account.ID, id)
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	if r.Method == http.MethodGet {
		respondJSON(w, http.StatusOK, item)
		return
	}
	if r.Method == http.MethodPatch {
		idem := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
		if idem == "" {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "billing.handler.idempotency_key_required"))
			return
		}
		var change service.SubscriptionPlanChange
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&change); err != nil {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "billing.handler.invalid_plan_change"))
			return
		}
		if strings.TrimSpace(change.Effective) == "" {
			change.Effective = "immediate"
		}
		updated, err := h.billingService.ChangeSubscriptionPlan(r.Context(), id, change, strconv.FormatInt(user.ID, 10), realClientIP(r), idem)
		if err != nil {
			billingAdminError(w, r, err)
			return
		}
		response := map[string]any{"subscription": updated}
		if strings.EqualFold(change.Effective, "immediate") && updated.PlanID == strings.TrimSpace(change.PlanID) {
			if invoiceID, invoiceErr := h.billingService.SubscriptionPlanChangeInvoiceID(r.Context(), account.ID, id, updated.PlanID, updated.Cycle); invoiceErr == nil {
				if checkout, providerID, checkoutErr := h.billingService.CreateCheckout(r.Context(), account.ID, invoiceID, billingReturnURL(r, h.cfg, invoiceID), idem+":plan-change", "user", strconv.FormatInt(user.ID, 10), realClientIP(r)); checkoutErr == nil {
					response["checkout"] = checkout
					response["provider_id"] = providerID
				}
			}
		}
		respondJSON(w, http.StatusOK, response)
		return
	}
	idem := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idem == "" {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "billing.handler.idempotency_key_required"))
		return
	}
	if err := h.billingService.RequestSubscriptionCancellation(r.Context(), id, false, false, idem); err != nil {
		billingAdminError(w, r, err)
		return
	}
	respondJSON(w, http.StatusOK, map[string]bool{"cancel_at_period_end": true})
}

func (h *UserHandler) userBillingSubscriptionAction(w http.ResponseWriter, r *http.Request, cancel bool) {
	if h.billingService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "billing.handler.authentication_required"))
		return
	}
	accountID, err := h.billingService.SubscriptionAccountID(r.Context(), chi.URLParam(r, "subscription_id"))
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	account, err := h.authorizedBillingAccount(r.Context(), user, accountID)
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	id := chi.URLParam(r, "subscription_id")
	if _, err := h.billingService.GetAccountSubscription(r.Context(), account.ID, id); err != nil {
		billingAdminError(w, r, err)
		return
	}
	idem := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idem == "" {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "billing.handler.idempotency_key_required"))
		return
	}
	if cancel {
		var in struct {
			Immediate bool `json:"immediate"`
			Confirm   bool `json:"confirm_immediate"`
		}
		if r.Body != nil && r.ContentLength != 0 {
			if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&in) != nil {
				respondError(w, http.StatusBadRequest, i18n.Tr(r, "billing.handler.invalid_cancellation_request"))
				return
			}
		}
		err = h.billingService.RequestSubscriptionCancellation(r.Context(), id, in.Immediate, in.Confirm, idem)
	} else {
		err = h.billingService.ResumeSubscription(r.Context(), id, idem)
	}
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	respondJSON(w, http.StatusOK, map[string]bool{"updated": true})
}

func (h *UserHandler) APIUserBillingInvoices(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "billing.handler.authentication_required"))
		return
	}
	account, err := h.authorizedBillingAccount(r.Context(), user, chi.URLParam(r, "account_id"))
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	items, err := h.billingService.ListAccountInvoices(r.Context(), account.ID, 100)
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"invoices": items})
}

// APIUserBillingUsage returns aggregate usage for the authenticated user's
// billing account and never exposes individual usage dimensions.
func (h *UserHandler) APIUserBillingUsage(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "billing.handler.authentication_required"))
		return
	}
	account, err := h.authorizedBillingAccount(r.Context(), user, chi.URLParam(r, "account_id"))
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	items, err := h.billingService.ListAccountUsage(r.Context(), account.ID)
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"usage": items})
}

func (h *UserHandler) APIUserBillingPaymentMethods(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "billing.handler.authentication_required"))
		return
	}
	account, err := h.authorizedBillingAccount(r.Context(), user, chi.URLParam(r, "account_id"))
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	if r.Method == http.MethodGet {
		methods, err := h.billingService.ListPaymentMethods(r.Context(), account.ID)
		if err != nil {
			billingAdminError(w, r, err)
			return
		}
		respondJSON(w, http.StatusOK, map[string]any{"payment_methods": methods})
		return
	}
	var input struct {
		ProviderID        string `json:"provider_id"`
		ProviderReference string `json:"provider_reference"`
		MethodType        string `json:"method_type"`
		DisplayLabel      string `json:"display_label"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&input) != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "billing.handler.invalid_payment_method_token"))
		return
	}
	method, err := h.billingService.AddPaymentMethod(r.Context(), account.ID, input.ProviderID, input.ProviderReference, input.MethodType, input.DisplayLabel)
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	respondJSON(w, http.StatusCreated, method)
}

func (h *UserHandler) APIUserBillingPaymentMethodSetup(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "billing.handler.authentication_required"))
		return
	}
	account, err := h.authorizedBillingAccount(r.Context(), user, chi.URLParam(r, "account_id"))
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	var input struct {
		IdempotencyKey string `json:"idempotency_key"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&input) != nil || strings.TrimSpace(input.IdempotencyKey) == "" {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "billing.handler.idempotency_key_required"))
		return
	}
	returnURL := strings.TrimSuffix(billingReturnURL(r, h.cfg, ""), "?invoice_id=") + "?setup=complete&session_id={CHECKOUT_SESSION_ID}"
	checkout, err := h.billingService.CreatePaymentMethodSetup(r.Context(), account.ID, returnURL, input.IdempotencyKey)
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	respondJSON(w, http.StatusCreated, map[string]string{"provider": "stripe", "redirect_url": checkout.RedirectURL})
}

func (h *UserHandler) APIUserBillingPaymentMethodDelete(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "billing.handler.authentication_required"))
		return
	}
	accountID, err := h.billingService.PaymentMethodAccountID(r.Context(), chi.URLParam(r, "method_id"))
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	account, err := h.authorizedBillingAccount(r.Context(), user, accountID)
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	if err := h.billingService.DeletePaymentMethod(r.Context(), account.ID, chi.URLParam(r, "method_id")); err != nil {
		billingAdminError(w, r, err)
		return
	}
	respondJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (h *UserHandler) APIUserBillingInvoice(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "billing.handler.authentication_required"))
		return
	}
	accountID, err := h.billingService.InvoiceAccountID(r.Context(), chi.URLParam(r, "invoice_id"))
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	account, err := h.authorizedBillingAccount(r.Context(), user, accountID)
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	invoice, err := h.billingService.GetAccountInvoice(r.Context(), account.ID, chi.URLParam(r, "invoice_id"))
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	respondJSON(w, http.StatusOK, invoice)
}

// BillingInvoicePage renders an invoice only after account ownership is
// established from the signed-in user's session.
func (h *UserHandler) BillingInvoicePage(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if h.billingService == nil {
		http.Error(w, i18n.Tr(r, "billing.handler.unavailable"), http.StatusServiceUnavailable)
		return
	}
	accountID, err := h.billingService.InvoiceAccountID(r.Context(), chi.URLParam(r, "invoice_id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	account, err := h.authorizedBillingAccount(r.Context(), user, accountID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	invoice, err := h.billingService.GetAccountInvoice(r.Context(), account.ID, chi.URLParam(r, "invoice_id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	data := struct {
		tmpl.Data
		Invoice service.BillingInvoice
	}{Data: h.userPageData(r, "Invoice "+invoice.Number, user), Invoice: invoice}
	h.renderer.Render(w, "template/user/billing_invoice.tmpl", data)
}

func (h *UserHandler) APIUserBillingInvoiceExport(w http.ResponseWriter, r *http.Request) {
	if h.billingService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	user, ok := getUserFromRequest(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "billing.handler.authentication_required"))
		return
	}
	accountID, err := h.billingService.InvoiceAccountID(r.Context(), chi.URLParam(r, "invoice_id"))
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	account, err := h.authorizedBillingAccount(r.Context(), user, accountID)
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	invoice, err := h.billingService.GetAccountInvoice(r.Context(), account.ID, chi.URLParam(r, "invoice_id"))
	if err != nil {
		billingAdminError(w, r, err)
		return
	}
	file := "invoice-" + strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, invoice.Number)
	switch strings.ToLower(r.URL.Query().Get("format")) {
	case "csv":
		var body strings.Builder
		writer := csv.NewWriter(&body)
		_ = writer.Write([]string{"invoice_number", "state", "currency", "subtotal_minor", "tax_minor", "total_minor", "paid_minor", "due_at", "issued_at"})
		_ = writer.Write([]string{invoice.Number, invoice.State, invoice.Currency, strconv.FormatInt(invoice.SubtotalMinor, 10), strconv.FormatInt(invoice.TaxMinor, 10), strconv.FormatInt(invoice.TotalMinor, 10), strconv.FormatInt(invoice.PaidMinor, 10), strconv.FormatInt(invoice.DueAt, 10), strconv.FormatInt(invoice.IssuedAt, 10)})
		_ = writer.Write([]string{})
		_ = writer.Write([]string{"description", "quantity", "unit_minor", "tax_rate_bps"})
		for _, item := range invoice.Items {
			_ = writer.Write([]string{item.Description, strconv.FormatInt(item.Quantity, 10), strconv.FormatInt(item.UnitMinor, 10), strconv.FormatInt(item.TaxRateBPS, 10)})
		}
		writer.Flush()
		if err := writer.Error(); err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "billing.handler.invoice_export_failed"))
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s.csv\"", file))
		_, _ = w.Write([]byte(body.String()))
	case "pdf":
		body, err := service.RenderBillingInvoicePDF(invoice)
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "billing.handler.invoice_export_failed"))
			return
		}
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s.pdf\"", file))
		_, _ = w.Write(body)
	default:
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "billing.handler.choose_csv_pdf"))
	}
}
