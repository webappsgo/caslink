package service

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

// Query tests exercise owner scoping and safe summary projections used by the
// billing pages, including the limit normalization at both ends.
func TestBillingQueryViewsRespectAccountScopeAndLimits(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	svc, err := NewBillingService(st, bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	a, err := svc.EnsureAccount(ctx, "user", 71, "A", "a@example.test", "USD")
	if err != nil {
		t.Fatal(err)
	}
	b, err := svc.EnsureAccount(ctx, "user", 72, "B", "b@example.test", "USD")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := svc.CreateInvoice(ctx, a.ID, "", "T-", "USD", nowUnix()+int64(i)+3600, []BillingInvoiceItem{{Description: "service", Quantity: 1, UnitMinor: 100}}, "admin", "1"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := svc.CreateInvoice(ctx, b.ID, "", "T-", "USD", nowUnix()+3600, []BillingInvoiceItem{{Description: "other", Quantity: 1, UnitMinor: 200}}, "admin", "1"); err != nil {
		t.Fatal(err)
	}
	got, err := svc.ListAccountInvoices(ctx, a.ID, 1)
	if err != nil || len(got) != 1 || got[0].AccountID != a.ID {
		t.Fatalf("scoped invoice list = %+v, %v", got, err)
	}
	all, err := svc.ListAccountInvoices(ctx, a.ID, 0)
	if err != nil || len(all) != 3 {
		t.Fatalf("default-limit invoice list = %d, %v; want 3", len(all), err)
	}
	admin, err := svc.ListInvoices(ctx, 5000)
	if err != nil || len(admin) != 4 {
		t.Fatalf("capped admin invoice list = %d, %v; want 4", len(admin), err)
	}
	if _, err := svc.GetAccountInvoice(ctx, b.ID, all[0].ID); !errors.Is(err, ErrBillingNotFound) {
		t.Fatalf("cross-account invoice lookup error = %v", err)
	}
	if owner, err := svc.AccountForOwner(ctx, "user", 71); err != nil || owner.ID != a.ID {
		t.Fatalf("account owner lookup = %+v, %v", owner, err)
	}
	if _, err := svc.AccountForOwner(ctx, "user", 999); !errors.Is(err, ErrBillingNotFound) {
		t.Fatalf("missing owner lookup error = %v", err)
	}
}

// Tax credentials are validated before persistence, encrypted at rest, and
// read access is audited while returning only the requested provider fields.
func TestBillingTaxCredentialQueryContract(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	svc, err := NewBillingService(st, bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SaveTaxProviderCredentials(ctx, "hmrc", map[string]string{"client_id": "id", "client_secret": "secret", "environment": "sandbox"}, "admin", "7", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	var ciphertext string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT credentials_ciphertext FROM billing_tax_provider_credentials WHERE provider_id='hmrc'`).Scan(&ciphertext); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(ciphertext, "secret") || ciphertext == "" {
		t.Fatalf("credential ciphertext contains plaintext or is empty: %q", ciphertext)
	}
	credentials, err := svc.TaxProviderCredentials(ctx, " HMRC ", "admin", "7", "192.0.2.2")
	if err != nil || credentials["client_secret"] != "secret" || credentials["environment"] != "sandbox" {
		t.Fatalf("credentials read = %#v, %v", credentials, err)
	}
	if err := svc.SaveTaxProviderCredentials(ctx, "hmrc", map[string]string{"client_id": "id", "client_secret": "secret", "unexpected": "value"}, "admin", "7", ""); !errors.Is(err, ErrBillingInvalid) {
		t.Fatalf("unexpected credential field error = %v", err)
	}
	if _, err := svc.TaxProviderCredentials(ctx, "abr", "admin", "7", ""); !errors.Is(err, ErrBillingNotFound) {
		t.Fatalf("missing credentials error = %v", err)
	}
	entries, err := svc.ListAudit(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	saved, accessed := false, false
	for _, entry := range entries {
		saved = saved || entry["action"] == "tax_provider.credentials_saved"
		accessed = accessed || entry["action"] == "tax_provider.credentials_accessed"
	}
	if !saved || !accessed {
		t.Fatalf("credential audit actions saved=%v accessed=%v: %#v", saved, accessed, entries)
	}
}

func TestBillingAdminQueriesAndPlanLifecycle(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	svc, err := NewBillingService(st, bytes.Repeat([]byte{5}, 32))
	if err != nil {
		t.Fatal(err)
	}
	accountIDs := make([]string, 0, 2)
	for _, account := range []BillingAccount{
		{OwnerType: "user", OwnerID: 81, Name: "A", Email: "a@example.test", Currency: "USD"},
		{OwnerType: "user", OwnerID: 82, Name: "B", Email: "b@example.test", Currency: "CAD"},
	} {
		created, err := svc.EnsureAccount(ctx, account.OwnerType, account.OwnerID, account.Name, account.Email, account.Currency)
		if err != nil {
			t.Fatal(err)
		}
		accountIDs = append(accountIDs, created.ID)
	}
	accounts, err := svc.ListAccounts(ctx, 1)
	if err != nil || len(accounts) != 1 {
		t.Fatalf("limited account list = %+v, %v", accounts, err)
	}
	accounts, err = svc.ListAccounts(ctx, 0)
	if err != nil || len(accounts) != 2 {
		t.Fatalf("default account list = %+v, %v", accounts, err)
	}

	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_usage_meters(id,name,meter_type,reset_policy,enforcement,created_at,updated_at) VALUES('requests','Requests','Counter','HARD_RESET','ALLOW_WITH_WARNING',1,1)`); err != nil {
		t.Fatal(err)
	}
	for _, record := range []struct {
		account string
		value   int64
		key     string
	}{
		{accountIDs[0], 4_000_000, "usage-a-1"}, {accountIDs[0], 6_000_000, "usage-a-2"}, {accountIDs[1], 99_000_000, "usage-b-1"},
	} {
		if err := svc.AddUsage(ctx, record.account, "requests", record.value, 100, 200, nil, record.key); err != nil {
			t.Fatal(err)
		}
	}
	usage, err := svc.ListAccountUsage(ctx, accountIDs[0])
	if err != nil || len(usage) != 1 || usage[0].ValueMicros != 10_000_000 || usage[0].PeriodStart != 100 || usage[0].PeriodEnd != 200 {
		t.Fatalf("account usage summary = %+v, %v", usage, err)
	}

	plan, err := svc.CreatePlan(ctx, BillingPlan{ID: "starter", Name: " Starter ", Currency: " usd ", Monthly: 100, Yearly: 1000, Visibility: "public", Active: true})
	if err != nil {
		t.Fatal(err)
	}
	plan.Name = "Starter Plus"
	plan.Monthly = 250
	if err := svc.UpdatePlan(ctx, plan); err != nil {
		t.Fatal(err)
	}
	plans, err := svc.ListPlans(ctx, false)
	if err != nil || len(plans) != 1 || plans[0].Name != "Starter Plus" || plans[0].Monthly != 250 {
		t.Fatalf("updated public plan list = %+v, %v", plans, err)
	}
	if err := svc.UpdatePlan(ctx, BillingPlan{ID: "starter", Name: "invalid", Currency: "USD", Visibility: "public", Limits: []byte("{"), Active: true}); !errors.Is(err, ErrBillingInvalid) {
		t.Fatalf("malformed plan limits error = %v", err)
	}
	if err := svc.UpdatePlan(ctx, BillingPlan{ID: "missing", Name: "Missing", Currency: "USD", Visibility: "public", Active: true}); !errors.Is(err, ErrBillingNotFound) {
		t.Fatalf("missing plan update error = %v", err)
	}
	if err := svc.DeactivatePlan(ctx, " starter "); err != nil {
		t.Fatal(err)
	}
	plans, err = svc.ListPlans(ctx, false)
	if err != nil || len(plans) != 0 {
		t.Fatalf("public plans after deactivation = %+v, %v", plans, err)
	}
	plans, err = svc.ListPlans(ctx, true)
	if err != nil || len(plans) != 1 || plans[0].Active || plans[0].Visibility != "hidden" {
		t.Fatalf("admin plan list after deactivation = %+v, %v", plans, err)
	}
	if err := svc.DeactivatePlan(ctx, "missing"); !errors.Is(err, ErrBillingNotFound) {
		t.Fatalf("missing plan deactivation error = %v", err)
	}
}

func TestBillingPaymentMethodQueriesKeepProviderTokensPrivate(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	svc, err := NewBillingService(st, bytes.Repeat([]byte{6}, 32))
	if err != nil {
		t.Fatal(err)
	}
	account, err := svc.EnsureAccount(ctx, "user", 91, "Owner", "owner@example.test", "USD")
	if err != nil {
		t.Fatal(err)
	}
	other, err := svc.EnsureAccount(ctx, "user", 92, "Other", "other@example.test", "USD")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterProvider(testBillingProvider{}); err != nil {
		t.Fatal(err)
	}
	if err := svc.SaveProviderCredentials(ctx, "stripe", map[string]string{"api_key": "sk_test_key", "webhook_secret": "whsec_test"}, "admin", "1", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if err := svc.ConfigureProvider(ctx, "stripe", true, true, 10, "admin", "1", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	method, err := svc.AddPaymentMethod(ctx, account.ID, " STRIPE ", "cus_owner:pm_card", " CARD ", " Personal card ")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AddPaymentMethod(ctx, account.ID, "stripe", "not-a-provider-token", "card", "bad"); !errors.Is(err, ErrBillingInvalid) {
		t.Fatalf("invalid Stripe reference error = %v", err)
	}
	var ciphertext string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT provider_reference FROM billing_payment_methods WHERE id=?`, method.ID).Scan(&ciphertext); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(ciphertext, "cus_owner") || strings.Contains(ciphertext, "pm_card") || ciphertext == "" {
		t.Fatalf("provider token was not encrypted: %q", ciphertext)
	}
	methods, err := svc.ListPaymentMethods(ctx, account.ID)
	if err != nil || len(methods) != 1 || methods[0].ID != method.ID || methods[0].DisplayLabel != "Personal card" {
		t.Fatalf("token-free payment method list = %+v, %v", methods, err)
	}
	if ownerID, err := svc.PaymentMethodAccountID(ctx, method.ID); err != nil || ownerID != account.ID {
		t.Fatalf("payment method account lookup = %q, %v", ownerID, err)
	}
	if err := svc.DeletePaymentMethod(ctx, other.ID, method.ID); !errors.Is(err, ErrBillingNotFound) {
		t.Fatalf("cross-account payment method delete error = %v", err)
	}
	if err := svc.DeletePaymentMethod(ctx, account.ID, method.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.PaymentMethodAccountID(ctx, method.ID); !errors.Is(err, ErrBillingNotFound) {
		t.Fatalf("deleted payment method account lookup error = %v", err)
	}
	if err := svc.DeletePaymentMethod(ctx, account.ID, method.ID); !errors.Is(err, ErrBillingNotFound) {
		t.Fatalf("missing payment method delete error = %v", err)
	}
	if _, err := svc.CreatePaymentMethodSetup(ctx, "", "", ""); !errors.Is(err, ErrBillingInvalid) {
		t.Fatalf("invalid payment method setup error = %v", err)
	}
	if _, err := svc.CreatePaymentMethodSetup(ctx, account.ID, "", "setup-unsupported"); !errors.Is(err, ErrBillingUnsupported) {
		t.Fatalf("unconfigured payment method setup error = %v", err)
	}
	if _, err := svc.CreatePaymentMethodSetup(ctx, "missing", "", "setup-missing"); !errors.Is(err, ErrBillingNotFound) {
		t.Fatalf("missing account setup error = %v", err)
	}
}

func TestBillingWebhookSummaryAndAccountInvoiceLookup(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	svc, err := NewBillingService(st, bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	account, err := svc.EnsureAccount(ctx, "user", 101, "Owner", "owner@example.test", "USD")
	if err != nil {
		t.Fatal(err)
	}
	invoice, err := svc.CreateInvoice(ctx, account.ID, "", "INV-", "USD", nowUnix()+3600, []BillingInvoiceItem{{Description: "Plan", Quantity: 1, UnitMinor: 1200}}, "admin", "1")
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := svc.GetAccountInvoice(ctx, account.ID, invoice.ID)
	if err != nil || len(loaded.Items) != 1 || loaded.Items[0].Description != "Plan" {
		t.Fatalf("invoice lookup with items = %+v, %v", loaded, err)
	}
	if _, err := svc.GetAccountInvoice(ctx, "other-account", invoice.ID); !errors.Is(err, ErrBillingNotFound) {
		t.Fatalf("cross-account invoice lookup error = %v", err)
	}
	if ownerID, err := svc.InvoiceAccountID(ctx, invoice.ID); err != nil || ownerID != account.ID {
		t.Fatalf("invoice account lookup = %q, %v", ownerID, err)
	}
	if _, err := svc.InvoiceAccountID(ctx, "missing"); !errors.Is(err, ErrBillingNotFound) {
		t.Fatalf("missing invoice account lookup error = %v", err)
	}
	if _, err := svc.StoreWebhookEvent(ctx, "stripe", BillingWebhook{EventID: "evt-summary", EventType: "payment.updated", Payload: []byte(`{"id":"evt-summary"}`)}); err != nil {
		t.Fatal(err)
	}
	webhooks, err := svc.ListWebhookEvents(ctx, 1)
	if err != nil || len(webhooks) != 1 || webhooks[0].ProviderID != "stripe" || webhooks[0].EventID != "evt-summary" {
		t.Fatalf("webhook summaries = %+v, %v", webhooks, err)
	}
	if err := svc.RegisterProvider(testBillingProvider{}); err != nil {
		t.Fatal(err)
	}
	accepted, err := svc.AcceptWebhook(ctx, " STRIPE ", []byte(`{"id":"evt-accepted"}`), http.Header{})
	if err != nil || !accepted {
		t.Fatalf("first signed webhook acceptance = %v, %v", accepted, err)
	}
	accepted, err = svc.AcceptWebhook(ctx, "stripe", []byte(`{"id":"evt-accepted"}`), http.Header{})
	if err != nil || accepted {
		t.Fatalf("duplicate webhook acceptance = %v, %v", accepted, err)
	}
	if _, err := svc.AcceptWebhook(ctx, "unknown", []byte(`{}`), http.Header{}); !errors.Is(err, ErrBillingUnsupported) {
		t.Fatalf("unknown webhook provider error = %v", err)
	}
	if err := svc.RunScheduled(ctx, "billing_usage_hourly"); err != nil {
		t.Fatalf("hourly usage scheduler task: %v", err)
	}
	for _, task := range []string{
		"billing_renewals",
		"billing_manual_renewal_notices",
		"billing_subscription_notices",
		"billing_usage_periods",
		"billing_provider_health",
		"billing_reconciliation",
		"billing_webhook_retry",
	} {
		if err := svc.RunScheduled(ctx, task); err != nil {
			t.Errorf("RunScheduled(%q): %v", task, err)
		}
	}
	if err := svc.RunScheduled(ctx, "unknown"); err == nil {
		t.Fatal("unknown billing scheduler task succeeded")
	}
}

// PDF rendering should preserve extractable Unicode text, escape PDF syntax,
// and create additional page objects when invoice item text exceeds one page.
func TestRenderBillingInvoicePDFEscapesAndPaginates(t *testing.T) {
	items := make([]BillingInvoiceItem, 25)
	for i := range items {
		items[i] = BillingInvoiceItem{Description: `café (service) \\ ` + strings.Repeat("word ", 24), Quantity: 1, UnitMinor: int64(i), TaxRateBPS: 500}
	}
	pdf, err := RenderBillingInvoicePDF(BillingInvoice{Number: "INV-1", State: "ISSUED", Currency: "USD", Items: items})
	if err != nil {
		t.Fatal(err)
	}
	content := string(pdf)
	if !strings.HasPrefix(content, "%PDF-1.7") || !strings.Contains(content, "/Count 2") {
		t.Fatalf("PDF header or pagination missing")
	}
	if !strings.Contains(content, "00630061006600E9") || !strings.Contains(content, "\\(") || !strings.Contains(content, "\\\\") {
		t.Fatalf("PDF text was not preserved and escaped")
	}
	if !strings.Contains(content, "startxref") || !strings.Contains(content, "%%EOF") {
		t.Fatalf("PDF cross-reference trailer missing")
	}
}
