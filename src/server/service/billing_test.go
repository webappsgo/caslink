package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestBuiltInProvidersMatchesConfiguredCatalog(t *testing.T) {
	providers := BuiltInProviders()
	want := []string{"stripe", "paddle", "paypal", "manual"}
	if len(providers) != len(want) {
		t.Fatalf("provider count = %d, want %d", len(providers), len(want))
	}
	for i, provider := range providers {
		if provider.ID != want[i] {
			t.Errorf("provider[%d].ID = %q, want %q", i, provider.ID, want[i])
		}
		if provider.ID != "manual" && (provider.Enabled || provider.State != "UNCONFIGURED") {
			t.Errorf("external provider %q must start disabled and unconfigured", provider.ID)
		}
	}
}

func TestBillingEncryptionKeySnapshotIsConcurrentSafe(t *testing.T) {
	service := &BillingService{key: bytes.Repeat([]byte{1}, 32)}
	var group sync.WaitGroup
	for worker := 0; worker < 6; worker++ {
		group.Add(1)
		go func(worker int) {
			defer group.Done()
			for iteration := 0; iteration < 200; iteration++ {
				if worker == 0 {
					if err := service.SetEncryptionKey(bytes.Repeat([]byte{byte(iteration%255 + 1)}, 32)); err != nil {
						t.Errorf("SetEncryptionKey: %v", err)
						return
					}
					continue
				}
				if key := service.encryptionKeySnapshot(); len(key) != 32 {
					t.Errorf("encryptionKeySnapshot() length = %d, want 32", len(key))
					return
				}
			}
		}(worker)
	}
	group.Wait()
}

func TestBillingServiceLifecycleAndAccounting(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	service, err := NewBillingService(st, bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}

	plan, err := service.CreatePlan(ctx, BillingPlan{Name: "Standard", Currency: "usd", Monthly: 1200, Yearly: 12000, GraceDays: 7, Active: true})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Currency != "USD" || plan.Visibility != "public" || string(plan.Limits) != "{}" {
		t.Fatalf("created plan normalization = %+v", plan)
	}
	plans, err := service.ListPlans(ctx, false)
	if err != nil || len(plans) != 1 || plans[0].ID != plan.ID {
		t.Fatalf("ListPlans = %+v, %v", plans, err)
	}
	if _, err := service.CreatePlan(ctx, BillingPlan{Name: "Invalid", Currency: "US", Active: true}); !errors.Is(err, ErrBillingInvalid) {
		t.Fatalf("invalid plan error = %v", err)
	}

	account, err := service.EnsureAccount(ctx, " USER ", 42, "Example Customer", "billing@example.test", "usd")
	if err != nil {
		t.Fatal(err)
	}
	accountAgain, err := service.EnsureAccount(ctx, "user", 42, "Ignored", "ignored@example.test", "USD")
	if err != nil || accountAgain.ID != account.ID || accountAgain.Name != account.Name {
		t.Fatalf("EnsureAccount existing = %+v, %v", accountAgain, err)
	}
	if _, err := service.EnsureAccount(ctx, "admin", 42, "", "", "USD"); !errors.Is(err, ErrBillingInvalid) {
		t.Fatalf("invalid owner type error = %v", err)
	}
	account.Address = BillingAddress{Country: "US", Region: "CA", Line1: "1 Main Street", City: "Example", PostalCode: "90000"}
	if err := service.UpdateAccount(ctx, account); err != nil {
		t.Fatal(err)
	}
	if err := service.SetTaxRate(ctx, "US", "CA", "digital_service", 1000, false, time.Now().UTC().Add(-time.Hour).Unix(), 0); err != nil {
		t.Fatal(err)
	}

	sub, err := service.CreateSubscription(ctx, account.ID, plan.ID, "monthly", "subscription-create-1")
	if err != nil || sub.State != "PENDING_ACTIVATION" {
		t.Fatalf("CreateSubscription = %+v, %v", sub, err)
	}
	retriedSub, err := service.CreateSubscription(ctx, account.ID, plan.ID, "monthly", "subscription-create-1")
	if err != nil || retriedSub.ID != sub.ID {
		t.Fatalf("idempotent CreateSubscription = %+v, %v", retriedSub, err)
	}
	if invoiceID, err := service.SubscriptionInvoiceID(ctx, account.ID, sub.ID); err != nil || invoiceID == "" {
		t.Fatalf("subscription invoice = %q, %v", invoiceID, err)
	}
	if err := service.TransitionSubscription(ctx, sub.ID, "ACTIVE", "payment_succeeded", "subscription-active-1"); err != nil {
		t.Fatal(err)
	}
	if err := service.TransitionSubscription(ctx, sub.ID, "ACTIVE", "payment_succeeded", "subscription-active-1"); err != nil {
		t.Fatalf("idempotent subscription transition: %v", err)
	}
	if err := service.TransitionSubscription(ctx, sub.ID, "EXPIRED", "invalid", "subscription-expired-1"); !errors.Is(err, ErrBillingConflict) {
		t.Fatalf("invalid transition error = %v", err)
	}

	dueAt := time.Now().UTC().Add(time.Hour).Unix()
	invoice, err := service.CreateInvoice(ctx, account.ID, sub.ID, "CAS-", "usd", dueAt, []BillingInvoiceItem{{Description: "Monthly service", Quantity: 1, UnitMinor: 1200, TaxRateBPS: 1000}}, "admin", "1")
	if err != nil {
		t.Fatal(err)
	}
	if invoice.Number != "CAS-000001" || invoice.SubtotalMinor != 1200 || invoice.TaxMinor != 120 || invoice.TotalMinor != 1320 {
		t.Fatalf("issued invoice totals = %+v", invoice)
	}
	if err := service.RecordManualPayment(ctx, invoice.ID, 500, "USD", "payment-1", "admin", "1", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	note, err := service.CreateCreditNote(ctx, invoice.ID, 100, "Approved adjustment", "admin", "1", "192.0.2.1", "credit-1")
	if err != nil || note.AmountMinor != 100 {
		t.Fatalf("CreateCreditNote = %+v, %v", note, err)
	}
	if err := service.RecordManualPayment(ctx, invoice.ID, 720, "USD", "payment-2", "admin", "1", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if err := service.RecordManualPayment(ctx, invoice.ID, 1, "USD", "payment-3", "admin", "1", "192.0.2.1"); !errors.Is(err, ErrBillingConflict) {
		t.Fatalf("overpayment error = %v", err)
	}
	var invoiceState string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT state FROM billing_invoices WHERE id=?`, invoice.ID).Scan(&invoiceState); err != nil || invoiceState != "PAID" {
		t.Fatalf("invoice state = %q, %v", invoiceState, err)
	}
	export, err := service.ExportBillingAccount(ctx, account.ID)
	if err != nil || len(export.Invoices) != 2 || len(export.CreditNotes) != 1 || len(export.PaymentAttempts) != 2 {
		t.Fatalf("billing export records = %+v, %v", export, err)
	}
	report, err := service.BillingReportSnapshot(ctx)
	if err != nil || report.ActiveSubscriptions != 1 || report.MRRByCurrency["USD"] != 1200 || report.TaxAssessedByJurisdiction["US/CA"] != 240 {
		t.Fatalf("billing report = %+v, %v", report, err)
	}

	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_usage_meters(id,name,meter_type,reset_policy,enforcement,created_at,updated_at) VALUES('links','Links','Counter','HARD_RESET','ALLOW_WITH_WARNING',1,1)`); err != nil {
		t.Fatal(err)
	}
	if err := service.AddUsage(ctx, account.ID, "links", 3_000_000, 100, 200, map[string]string{"source": "api"}, "usage-1"); err != nil {
		t.Fatal(err)
	}
	usage, err := service.UsageTotal(ctx, account.ID, "links", 100, 200)
	if err != nil || usage != 3_000_000 {
		t.Fatalf("UsageTotal = %d, %v", usage, err)
	}
	if err := service.AddUsage(ctx, account.ID, "links", 1, 200, 100, nil, "usage-invalid"); !errors.Is(err, ErrBillingInvalid) {
		t.Fatalf("invalid usage error = %v", err)
	}

	if err := service.SetTaxRate(ctx, "us", "ca", "digital_service", 825, false, 100, 0); err != nil {
		t.Fatal(err)
	}
	tax, review, err := service.CalculateTax(ctx, "US", "CA", "digital_service", 10000, false, "", 150)
	if err != nil || review || tax != 825 {
		t.Fatalf("CalculateTax = %d, review=%v, err=%v", tax, review, err)
	}
	_, review, err = service.CalculateTax(ctx, "US", "NY", "digital_service", 10000, false, "", 150)
	if err != nil || !review {
		t.Fatalf("missing tax rate review=%v, err=%v", review, err)
	}
}

func TestSubscriptionPlanChangesProrateQueueAndApply(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	service, err := NewBillingService(st, bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	account, err := service.EnsureAccount(ctx, "user", 88, "Customer", "customer@example.test", "USD")
	if err != nil {
		t.Fatal(err)
	}
	base, err := service.CreatePlan(ctx, BillingPlan{Name: "Base", Currency: "USD", Monthly: 10000, Yearly: 100000, Active: true})
	if err != nil {
		t.Fatal(err)
	}
	upgrade, err := service.CreatePlan(ctx, BillingPlan{Name: "Upgrade", Currency: "USD", Monthly: 20000, Yearly: 200000, Active: true})
	if err != nil {
		t.Fatal(err)
	}
	downgrade, err := service.CreatePlan(ctx, BillingPlan{Name: "Downgrade", Currency: "USD", Monthly: 5000, Yearly: 50000, Active: true})
	if err != nil {
		t.Fatal(err)
	}
	sub, err := service.CreateSubscription(ctx, account.ID, base.ID, "monthly", "plan-change-create")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Unix()
	periodStart, periodEnd := now-15*86400, now+15*86400
	if _, err = st.UsersDB.ExecContext(ctx, `UPDATE billing_subscriptions SET state='ACTIVE',period_start=?,period_end=? WHERE id=?`, periodStart, periodEnd, sub.ID); err != nil {
		t.Fatal(err)
	}
	changed, err := service.ChangeSubscriptionPlan(ctx, sub.ID, SubscriptionPlanChange{PlanID: upgrade.ID, Effective: "immediate"}, "88", "192.0.2.2", "plan-change-upgrade")
	if err != nil || changed.PlanID != upgrade.ID {
		t.Fatalf("immediate plan change = %+v, %v", changed, err)
	}
	replayed, err := service.ChangeSubscriptionPlan(ctx, sub.ID, SubscriptionPlanChange{PlanID: upgrade.ID, Effective: "immediate"}, "88", "192.0.2.2", "plan-change-upgrade")
	if err != nil || replayed.PlanID != upgrade.ID {
		t.Fatalf("idempotent plan change replay = %+v, %v", replayed, err)
	}
	if _, err = service.ChangeSubscriptionPlan(ctx, sub.ID, SubscriptionPlanChange{PlanID: downgrade.ID, Effective: "period_end", ConfirmDowngrade: true}, "88", "192.0.2.2", "plan-change-upgrade"); !errors.Is(err, ErrBillingConflict) {
		t.Fatalf("plan change idempotency conflict error = %v", err)
	}
	var invoiceCount int
	var invoiceSubtotal int64
	if err = st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*),SUM(subtotal_minor) FROM billing_invoices WHERE subscription_id=?`, sub.ID).Scan(&invoiceCount, &invoiceSubtotal); err != nil || invoiceCount != 2 || invoiceSubtotal < 14999 || invoiceSubtotal > 15000 {
		t.Fatalf("initial and proration invoices = count %d subtotal %d, %v; want count 2 subtotal 14999-15000", invoiceCount, invoiceSubtotal, err)
	}
	if _, err = service.ChangeSubscriptionPlan(ctx, sub.ID, SubscriptionPlanChange{PlanID: downgrade.ID, Effective: "period_end"}, "88", "192.0.2.2", "plan-change-downgrade-unconfirmed"); !errors.Is(err, ErrBillingInvalid) {
		t.Fatalf("unconfirmed downgrade error = %v", err)
	}
	queued, err := service.ChangeSubscriptionPlan(ctx, sub.ID, SubscriptionPlanChange{PlanID: downgrade.ID, Effective: "period_end", ConfirmDowngrade: true}, "88", "192.0.2.2", "plan-change-downgrade")
	if err != nil || queued.PlanID != upgrade.ID || queued.PendingPlanID != downgrade.ID || queued.PendingChangeAt != periodEnd {
		t.Fatalf("queued downgrade = %+v, %v", queued, err)
	}
	if _, err = st.UsersDB.ExecContext(ctx, `UPDATE billing_subscriptions SET period_end=? WHERE id=?`, now-1, sub.ID); err != nil {
		t.Fatal(err)
	}
	if err = service.processBillingRenewals(ctx); err != nil {
		t.Fatal(err)
	}
	var planID, pending string
	if err = st.UsersDB.QueryRowContext(ctx, `SELECT plan_id,pending_plan_id FROM billing_subscriptions WHERE id=?`, sub.ID).Scan(&planID, &pending); err != nil || planID != downgrade.ID || pending != "" {
		t.Fatalf("period-end plan = %q pending=%q err=%v", planID, pending, err)
	}
}

func TestBillingSubscriptionCancellationWebhookAndAuditQueries(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	svc, err := NewBillingService(st, bytes.Repeat([]byte{11}, 32))
	if err != nil {
		t.Fatal(err)
	}
	account, err := svc.EnsureAccount(ctx, "user", 901, "Customer", "customer@example.test", "USD")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := svc.CreatePlan(ctx, BillingPlan{Name: "Standard", Currency: "USD", Monthly: 1200, Active: true})
	if err != nil {
		t.Fatal(err)
	}
	sub, err := svc.CreateSubscription(ctx, account.ID, plan.ID, "monthly", "query-subscription-create")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.TransitionSubscription(ctx, sub.ID, "ACTIVE", "payment_succeeded", "query-subscription-active"); err != nil {
		t.Fatal(err)
	}
	items, err := svc.ListAccountSubscriptions(ctx, account.ID)
	if err != nil || len(items) != 1 || items[0].ID != sub.ID {
		t.Fatalf("ListAccountSubscriptions = %+v, %v", items, err)
	}
	owned, err := svc.GetAccountSubscription(ctx, account.ID, sub.ID)
	if err != nil || owned.ID != sub.ID {
		t.Fatalf("GetAccountSubscription = %+v, %v", owned, err)
	}
	if _, err := svc.GetAccountSubscription(ctx, "other-account", sub.ID); !errors.Is(err, ErrBillingNotFound) {
		t.Fatalf("cross-account subscription lookup error = %v", err)
	}
	if err := svc.RequestSubscriptionCancellation(ctx, sub.ID, true, false, "cancel-unconfirmed"); !errors.Is(err, ErrBillingInvalid) {
		t.Fatalf("unconfirmed immediate cancellation error = %v", err)
	}
	if err := svc.RequestSubscriptionCancellation(ctx, sub.ID, false, false, "cancel-period-end"); err != nil {
		t.Fatal(err)
	}
	if err := svc.RequestSubscriptionCancellation(ctx, sub.ID, false, false, "cancel-period-end"); err != nil {
		t.Fatalf("idempotent cancellation replay: %v", err)
	}
	if err := svc.ResumeSubscription(ctx, sub.ID, "resume-period-end"); err != nil {
		t.Fatal(err)
	}
	if err := svc.ResumeSubscription(ctx, sub.ID, "resume-period-end"); err != nil {
		t.Fatalf("idempotent resume replay: %v", err)
	}
	owned, err = svc.GetAccountSubscription(ctx, account.ID, sub.ID)
	if err != nil || owned.CancelAtPeriodEnd {
		t.Fatalf("resumed subscription = %+v, %v", owned, err)
	}
	if _, err := svc.StoreWebhookEvent(ctx, "stripe", BillingWebhook{}); !errors.Is(err, ErrBillingInvalid) {
		t.Fatalf("invalid webhook event error = %v", err)
	}
	event := BillingWebhook{EventID: "evt-unique", EventType: "payment.succeeded", Payload: json.RawMessage(`{"id":"evt-unique"}`)}
	inserted, err := svc.StoreWebhookEvent(ctx, "stripe", event)
	if err != nil || !inserted {
		t.Fatalf("StoreWebhookEvent first call = %v, %v", inserted, err)
	}
	inserted, err = svc.StoreWebhookEvent(ctx, "stripe", event)
	if err != nil || inserted {
		t.Fatalf("StoreWebhookEvent duplicate = %v, %v", inserted, err)
	}
	audit, err := svc.ListAudit(ctx, 0)
	if err != nil || len(audit) == 0 {
		t.Fatalf("ListAudit = %d rows, %v", len(audit), err)
	}
	if _, ok := audit[0]["action"]; !ok {
		t.Fatalf("audit row missing action: %+v", audit[0])
	}
}

func TestBillingReconciliationRepairsInvoiceStatesIdempotently(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	svc, err := NewBillingService(st, bytes.Repeat([]byte{12}, 32))
	if err != nil {
		t.Fatal(err)
	}
	account, err := svc.EnsureAccount(ctx, "user", 902, "Customer", "customer@example.test", "USD")
	if err != nil {
		t.Fatal(err)
	}
	create := func(prefix string, dueAt int64, state string, paid, credited int64) BillingInvoice {
		t.Helper()
		invoice, createErr := svc.CreateInvoice(ctx, account.ID, "", prefix, "USD", nowUnix()+3600, []BillingInvoiceItem{{Description: prefix, Quantity: 1, UnitMinor: 100}}, "admin", "1")
		if createErr != nil {
			t.Fatal(createErr)
		}
		if _, execErr := st.UsersDB.ExecContext(ctx, `UPDATE billing_invoices SET state=?,paid_minor=?,credited_minor=?,due_at=? WHERE id=?`, state, paid, credited, dueAt, invoice.ID); execErr != nil {
			t.Fatal(execErr)
		}
		return invoice
	}
	checks := []struct {
		invoice BillingInvoice
		want    string
	}{
		{create("past-due", nowUnix()-10, "ISSUED", 0, 0), "OVERDUE"},
		{create("future-overdue", nowUnix()+3600, "OVERDUE", 0, 0), "DUE"},
		{create("partial", 0, "ISSUED", 20, 0), "PARTIAL"},
		{create("paid", 0, "PARTIAL", 100, 0), "PAID"},
		{create("credited", 0, "ISSUED", 0, 100), "CREDITED"},
		{create("partially-credited", 0, "ISSUED", 0, 10), "PARTIALLY_CREDITED"},
	}
	if err := svc.RunScheduled(ctx, "billing_reconciliation"); err != nil {
		t.Fatal(err)
	}
	for _, check := range checks {
		var state string
		if err := st.UsersDB.QueryRowContext(ctx, `SELECT state FROM billing_invoices WHERE id=?`, check.invoice.ID).Scan(&state); err != nil {
			t.Fatal(err)
		}
		if state != check.want {
			t.Errorf("invoice %s state = %q, want %q", check.invoice.ID, state, check.want)
		}
	}
	if err := svc.RunScheduled(ctx, "billing_reconciliation"); err != nil {
		t.Fatalf("idempotent reconciliation: %v", err)
	}
}

func TestBillingWebhookRetriesPersistFailureAndStopAtLimit(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	svc, err := NewBillingService(st, bytes.Repeat([]byte{13}, 32))
	if err != nil {
		t.Fatal(err)
	}
	inserted, err := svc.StoreWebhookEvent(ctx, "stripe", BillingWebhook{
		EventID:   "evt-unknown-type",
		EventType: "payment_intent.succeeded",
		Payload:   json.RawMessage(`[]`),
	})
	if err != nil || !inserted {
		t.Fatalf("store webhook = %v, %v", inserted, err)
	}
	for attempt := 1; attempt <= 10; attempt++ {
		if err := svc.RunScheduled(ctx, "billing_webhook_retry"); err == nil {
			t.Fatalf("attempt %d unexpectedly succeeded", attempt)
		}
		var state string
		var attempts int
		if err := st.UsersDB.QueryRowContext(ctx, `SELECT state,attempts FROM billing_webhook_events WHERE provider_id='stripe' AND provider_event_id='evt-unknown-type'`).Scan(&state, &attempts); err != nil {
			t.Fatal(err)
		}
		wantState := "RETRY"
		if attempt == 10 {
			wantState = "FAILED"
		}
		if state != wantState || attempts != attempt {
			t.Fatalf("attempt %d persisted state=%q attempts=%d", attempt, state, attempts)
		}
	}
	if err := svc.RunScheduled(ctx, "billing_webhook_retry"); err != nil {
		t.Fatalf("exhausted webhook was retried: %v", err)
	}
}

func TestBillingWebhookMatchesInvoiceIDWhenReferenceIsAmbiguous(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	svc, err := NewBillingService(st, bytes.Repeat([]byte{21}, 32))
	if err != nil {
		t.Fatal(err)
	}
	account, err := svc.EnsureAccount(ctx, "user", 23, "Example", "billing@example.test", "USD")
	if err != nil {
		t.Fatal(err)
	}
	first, err := svc.CreateInvoice(ctx, account.ID, "", "CAS-", "USD", time.Now().UTC().Add(time.Hour).Unix(), []BillingInvoiceItem{{Description: "First", Quantity: 1, UnitMinor: 500}}, "admin", "1")
	if err != nil {
		t.Fatal(err)
	}
	second, err := svc.CreateInvoice(ctx, account.ID, "", "CAS-", "USD", time.Now().UTC().Add(time.Hour).Unix(), []BillingInvoiceItem{{Description: "Second", Quantity: 1, UnitMinor: 500}}, "admin", "1")
	if err != nil {
		t.Fatal(err)
	}
	for _, attempt := range []struct {
		id        string
		invoiceID string
		key       string
	}{{"attempt-first", first.ID, "checkout:first"}, {"attempt-second", second.ID, "checkout:second"}} {
		if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_payment_attempts(id,account_id,invoice_id,provider_id,provider_reference,amount_minor,currency,state,error_code,idempotency_key,created_at,updated_at) VALUES(?,?,?,'stripe','pi-shared',500,'USD','PENDING','',?,1,1)`, attempt.id, account.ID, attempt.invoiceID, attempt.key); err != nil {
			t.Fatal(err)
		}
	}
	payload, err := json.Marshal(map[string]any{
		"data": map[string]any{"object": map[string]any{
			"id": "pi-shared", "currency": "usd", "amount_received": 500,
			"metadata": map[string]any{"invoice_id": second.ID},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StoreWebhookEvent(ctx, "stripe", BillingWebhook{EventID: "evt-invoice-specific", EventType: "payment_intent.succeeded", Payload: payload}); err != nil {
		t.Fatal(err)
	}
	if err := svc.ProcessWebhookEvents(ctx); err != nil {
		t.Fatal(err)
	}
	firstAfter, err := svc.GetAccountInvoice(ctx, account.ID, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	secondAfter, err := svc.GetAccountInvoice(ctx, account.ID, second.ID)
	if err != nil {
		t.Fatal(err)
	}
	if firstAfter.PaidMinor != 0 || firstAfter.State == "PAID" {
		t.Fatalf("invoice without matching provider invoice ID was paid: %+v", firstAfter)
	}
	if secondAfter.PaidMinor != 500 || secondAfter.State != "PAID" {
		t.Fatalf("matching invoice was not paid: %+v", secondAfter)
	}
}

func TestBillingProviderCheckoutSafetyHelpers(t *testing.T) {
	first := providerIdempotencyKey("paypal", "checkout-123")
	if first != providerIdempotencyKey("paypal", "checkout-123") || len(first) != 32 {
		t.Fatalf("PayPal idempotency key = %q, not stable 128-bit hex", first)
	}
	if got := providerIdempotencyKey("stripe", "checkout-123"); got != "checkout-123" {
		t.Fatalf("Stripe idempotency key = %q", got)
	}
	for _, tc := range []struct {
		provider    string
		test        bool
		credentials map[string]string
		url         string
		want        bool
	}{
		{"stripe", true, nil, "https://checkout.stripe.com/c/pay", true},
		{"stripe", true, nil, "https://attacker.example/c/pay", false},
		{"paypal", true, nil, "https://www.sandbox.paypal.com/checkoutnow", true},
		{"paypal", true, nil, "https://www.paypal.com/checkoutnow", false},
		{"paddle", true, map[string]string{"checkout_domain": "billing.example.test"}, "https://billing.example.test/pay?txn=1", true},
		{"paddle", true, map[string]string{"checkout_domain": "billing.example.test"}, "https://attacker.example/pay", false},
		{"stripe", false, nil, "https://checkout.stripe.com:444/pay", false},
	} {
		if got := validCheckoutRedirect(tc.provider, tc.test, tc.credentials, tc.url); got != tc.want {
			t.Errorf("validCheckoutRedirect(%s, %q) = %v, want %v", tc.provider, tc.url, got, tc.want)
		}
	}
}

func TestBillingUnknownAttemptResolutionRequiresEvidence(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	billing, err := NewBillingService(st, bytes.Repeat([]byte{6}, 32))
	if err != nil {
		t.Fatal(err)
	}
	account, err := billing.EnsureAccount(ctx, "user", 7, "Example", "billing@example.test", "USD")
	if err != nil {
		t.Fatal(err)
	}
	invoice, err := billing.CreateInvoice(ctx, account.ID, "", "CAS-", "USD", time.Now().UTC().Add(time.Hour).Unix(), []BillingInvoiceItem{{Description: "Service", Quantity: 1, UnitMinor: 500}}, "admin", "1")
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.UsersDB.ExecContext(ctx, `INSERT INTO billing_payment_attempts(id,account_id,invoice_id,provider_id,amount_minor,currency,state,error_code,idempotency_key,created_at,updated_at) VALUES('attempt-unknown',?,?, 'stripe',500,'USD','UNKNOWN','PROVIDER_OUTCOME_UNKNOWN','checkout:unknown',1,1)`, account.ID, invoice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := billing.ResolveUnknownPaymentAttempt(ctx, "attempt-unknown", "SUCCEEDED", "", "admin", "1", "192.0.2.1"); !errors.Is(err, ErrBillingInvalid) {
		t.Fatalf("missing evidence error = %v", err)
	}
	if err := billing.ResolveUnknownPaymentAttempt(ctx, "attempt-unknown", "SUCCEEDED", "processor transaction ref", "admin", "1", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	resolved, err := billing.ListUnknownPaymentAttempts(ctx, 10)
	if err != nil || len(resolved) != 0 {
		t.Fatalf("unresolved attempts = %+v, %v", resolved, err)
	}
	result, err := billing.GetAccountInvoice(ctx, account.ID, invoice.ID)
	if err != nil || result.State != "PAID" || result.PaidMinor != 500 {
		t.Fatalf("resolved invoice = %+v, %v", result, err)
	}
}

func TestBillingEINFormatVerification(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	billing, err := NewBillingService(st, bytes.Repeat([]byte{5}, 32))
	if err != nil {
		t.Fatal(err)
	}
	account, err := billing.EnsureAccount(ctx, "user", 9, "Example", "billing@example.test", "USD")
	if err != nil {
		t.Fatal(err)
	}
	account.Address = BillingAddress{Country: "US"}
	account.TaxID = "12-3456789"
	if err := billing.UpdateAccount(ctx, account); err != nil {
		t.Fatal(err)
	}
	if err := billing.VerifyAccountTaxID(ctx, account.ID, "admin", "1", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	verified, err := billing.GetAccountByID(ctx, account.ID)
	if err != nil || !verified.TaxIDVerified {
		t.Fatalf("EIN verification = %+v, %v", verified, err)
	}
}

func TestBillingWebhookPaymentMapping(t *testing.T) {
	stripe, err := parseBillingPaymentEvent("stripe", "checkout.session.completed", []byte(`{"data":{"object":{"id":"cs_1","currency":"usd","amount_total":1250,"metadata":{"invoice_id":"inv_1"}}}}`))
	if err != nil || !stripe.succeeded || stripe.invoiceID != "inv_1" || stripe.amount != 1250 || stripe.currency != "USD" || len(stripe.references) != 1 || stripe.references[0] != "cs_1" {
		t.Fatalf("Stripe payment event = %+v, %v", stripe, err)
	}
	paypal, err := parseBillingPaymentEvent("paypal", "PAYMENT.CAPTURE.COMPLETED", []byte(`{"resource":{"id":"cap_1","amount":{"currency_code":"USD","value":"12.34"},"supplementary_data":{"related_ids":{"order_id":"ord_1"}}}}`))
	if err != nil || !paypal.succeeded || paypal.amount != 1234 || paypal.currency != "USD" || len(paypal.references) != 2 {
		t.Fatalf("PayPal payment event = %+v, %v", paypal, err)
	}
	if paypal.refundReference != "cap_1" {
		t.Errorf("PayPal refund reference = %q, want capture ID", paypal.refundReference)
	}
	if _, err := parseBillingPaymentEvent("paypal", "PAYMENT.CAPTURE.COMPLETED", []byte(`{"resource":{"id":"cap_2","amount":{"currency_code":"USD","value":"invalid"}}}`)); !errors.Is(err, ErrBillingInvalid) {
		t.Fatalf("invalid PayPal amount error = %v, want ErrBillingInvalid", err)
	}
	if _, err := decimalToMinor("JPY", "1.01"); !errors.Is(err, ErrBillingInvalid) {
		t.Fatalf("fractional zero-decimal currency error = %v", err)
	}
}

func TestBillingProviderCapabilitiesAndUnsupportedLifecycle(t *testing.T) {
	stripe := newStripeProvider(nil)
	paypal := newPayPalProvider(nil, nil)
	paddle := newPaddleProvider(nil, nil)
	if caps := stripe.Capabilities(); !caps.Checkout || !caps.Recurring || !caps.Refund || !caps.PaymentMethods || caps.ManualCapture || caps.Authorization || caps.ProviderSubscriptions || caps.TransactionLookup || caps.TransactionListing {
		t.Fatalf("Stripe capabilities mismatch: %+v", caps)
	}
	if caps := paypal.Capabilities(); !caps.Checkout || !caps.Refund || caps.Recurring || caps.PaymentMethods || caps.ManualCapture || caps.Authorization || caps.ProviderSubscriptions || caps.TransactionLookup || caps.TransactionListing {
		t.Fatalf("PayPal capabilities mismatch: %+v", caps)
	}
	if caps := paddle.Capabilities(); !caps.Checkout || caps.Recurring || caps.Refund || caps.PaymentMethods || caps.ManualCapture || caps.Authorization || caps.ProviderSubscriptions || caps.TransactionLookup || caps.TransactionListing {
		t.Fatalf("Paddle capabilities mismatch: %+v", caps)
	}
	_, stripeCaptureErr := stripe.Capture(context.Background(), "pi_test", 1, "USD", "key", nil, true)
	_, paypalCaptureErr := paypal.Capture(context.Background(), "capture_test", 1, "USD", "key", nil, true)
	for name, err := range map[string]error{"stripe capture": stripeCaptureErr, "paypal capture": paypalCaptureErr, "paddle refund": paddle.Refund(context.Background(), BillingRefundRequest{}, nil, true)} {
		if !errors.Is(err, ErrBillingUnsupported) {
			t.Errorf("%s error = %v", name, err)
		}
	}
}

func TestStripeSetupAndPaddleDecimalWebhookMapping(t *testing.T) {
	setup, err := parseBillingPaymentEvent("stripe", "checkout.session.completed", []byte(`{"data":{"object":{"id":"cs_setup","mode":"setup","setup_intent":"seti_1","customer":"cus_1"}}}`))
	if err != nil || !setup.setupCheckout || setup.setupIntentID != "seti_1" || setup.customerID != "cus_1" {
		t.Fatalf("Stripe setup event = %+v, %v", setup, err)
	}
	attached, err := parseBillingPaymentEvent("stripe", "setup_intent.succeeded", []byte(`{"data":{"object":{"id":"seti_1","customer":"cus_1","payment_method":"pm_1","metadata":{"billing_setup_id":"setup_1"}}}}`))
	if err != nil || !attached.setupSucceeded || attached.setupID != "setup_1" || attached.paymentMethodID != "pm_1" {
		t.Fatalf("Stripe attached method event = %+v, %v", attached, err)
	}
	paid, err := parseBillingPaymentEvent("stripe", "checkout.session.completed", []byte(`{"data":{"object":{"id":"cs_paid","mode":"payment","payment_intent":"pi_paid","currency":"usd","amount_total":999,"metadata":{"invoice_id":"inv_1"}}}}`))
	if err != nil || !paid.succeeded || paid.refundReference != "pi_paid" || len(paid.references) != 2 {
		t.Fatalf("Stripe payment refund reference = %+v, %v", paid, err)
	}
	paddle, err := parseBillingPaymentEvent("paddle", "transaction.completed", []byte(`{"data":{"id":"txn_1","details":{"totals":{"currency_code":"USD","total":"12.34"}},"custom_data":{"invoice_id":"inv_1"}}}`))
	if err != nil || !paddle.succeeded || paddle.amount != 1234 {
		t.Fatalf("Paddle transaction event = %+v, %v", paddle, err)
	}
}

func TestBillingServiceRejectsMissingStoreAndAccount(t *testing.T) {
	st := newFullSchemaStore(t)
	if _, err := NewBillingService(nil, bytes.Repeat([]byte{1}, 32)); err == nil {
		t.Fatal("NewBillingService(nil) succeeded")
	}
	if _, err := NewBillingService(st, []byte("short")); err == nil {
		t.Fatal("NewBillingService accepted an invalid encryption key")
	}

	ctx := context.Background()
	service, err := NewBillingService(st, bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.readBillingAccount(ctx, "user", 1); !errors.Is(err, ErrBillingNotFound) {
		t.Fatalf("missing account error = %v", err)
	}
}

func TestBillingProviderCredentialLifecycle(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	service, err := NewBillingService(st, bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	providers, err := service.ListProviders(ctx)
	if err != nil || len(providers) != 4 {
		t.Fatalf("ListProviders = %d, %v", len(providers), err)
	}
	credentials := map[string]string{"api_key": "secret-value", "webhook_secret": "webhook-secret"}
	if err := service.SaveProviderCredentials(ctx, "stripe", credentials, "admin", "1", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	loaded, err := service.ProviderCredentials(ctx, "stripe")
	if err != nil || loaded["api_key"] != credentials["api_key"] {
		t.Fatalf("decrypted provider credentials = %v, %v", loaded, err)
	}
	var encrypted string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT credentials_ciphertext FROM billing_providers WHERE id='stripe'`).Scan(&encrypted); err != nil || encrypted == "" || encrypted == credentials["api_key"] {
		t.Fatalf("stored credentials are not encrypted: %q, %v", encrypted, err)
	}
	if err := service.RegisterProvider(testBillingProvider{}); err != nil {
		t.Fatal(err)
	}
	if err := service.ConfigureProvider(ctx, "stripe", true, false, 10, "admin", "1", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	priority, err := service.ProvidersInPriorityOrder(ctx)
	if err != nil || len(priority) != 1 || priority[0] != "stripe" {
		t.Fatalf("ProvidersInPriorityOrder = %v, %v", priority, err)
	}
	if err := service.ConfigureProvider(ctx, "stripe", false, true, 10, "admin", "1", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	priority, err = service.ProvidersInPriorityOrder(ctx)
	if err != nil || len(priority) != 0 {
		t.Fatalf("disabled provider order = %v, %v", priority, err)
	}
}

type testBillingProvider struct{}

func (testBillingProvider) ID() string { return "stripe" }
func (testBillingProvider) Capabilities() BillingCapabilities {
	return BillingCapabilities{Checkout: true, Recurring: true, Refund: true, PaymentMethods: true}
}
func (testBillingProvider) ValidateCredentials(_ context.Context, credentials map[string]string, _ bool) error {
	if credentials["api_key"] == "" {
		return ErrBillingInvalid
	}
	return nil
}
func (testBillingProvider) CreateCheckout(_ context.Context, _ BillingCheckoutRequest, _ map[string]string, _ bool) (BillingCheckout, error) {
	return BillingCheckout{ProviderReference: "ref"}, nil
}
func (testBillingProvider) Refund(context.Context, BillingRefundRequest, map[string]string, bool) error {
	return nil
}
func (testBillingProvider) ValidateWebhook(_ context.Context, _ []byte, _ httpHeader) (BillingWebhook, error) {
	return BillingWebhook{EventID: "event", EventType: "payment.succeeded", Payload: json.RawMessage(`{}`)}, nil
}
