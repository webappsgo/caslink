package service

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func newBillingRenewalFixture(t *testing.T, monthly int64) (*BillingService, string, string, string) {
	t.Helper()
	ctx := context.Background()
	service, err := NewBillingService(newFullSchemaStore(t), bytes.Repeat([]byte{8}, 32))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := service.CreatePlan(ctx, BillingPlan{Name: "Renewal", Currency: "USD", Monthly: monthly, Yearly: monthly * 12, GraceDays: 7, Active: true})
	if err != nil {
		t.Fatal(err)
	}
	account, err := service.EnsureAccount(ctx, "user", 91, "Renewal Customer", "renewal@example.test", "USD")
	if err != nil {
		t.Fatal(err)
	}
	idempotencyKey, err := billingID()
	if err != nil {
		t.Fatal(err)
	}
	subscription, err := service.CreateSubscription(ctx, account.ID, plan.ID, "monthly", "renewal-subscription-"+idempotencyKey)
	if err != nil {
		t.Fatal(err)
	}
	return service, account.ID, plan.ID, subscription.ID
}

func TestProcessBillingRenewalsAdvancesFreeAndCancelsAtPeriodEnd(t *testing.T) {
	ctx := context.Background()
	service, _, _, freeSubscriptionID := newBillingRenewalFixture(t, 0)
	now := time.Now().UTC()
	oldStart := now.AddDate(0, -1, 0).Unix()
	oldEnd := now.Add(-time.Hour).Unix()
	if _, err := service.db.ExecContext(ctx, `UPDATE billing_subscriptions SET state='ACTIVE',period_start=?,period_end=? WHERE id=?`, oldStart, oldEnd, freeSubscriptionID); err != nil {
		t.Fatal(err)
	}
	if err := service.processBillingRenewals(ctx); err != nil {
		t.Fatal(err)
	}
	var newStart, newEnd int64
	if err := service.db.QueryRowContext(ctx, `SELECT period_start,period_end FROM billing_subscriptions WHERE id=?`, freeSubscriptionID).Scan(&newStart, &newEnd); err != nil {
		t.Fatal(err)
	}
	if newStart != oldEnd || newEnd <= now.Unix() {
		t.Fatalf("free renewal period = %d..%d, expected start %d and future end", newStart, newEnd, oldEnd)
	}

	cancelService, _, _, cancellationID := newBillingRenewalFixture(t, 0)
	if _, err := cancelService.db.ExecContext(ctx, `UPDATE billing_subscriptions SET state='ACTIVE',period_start=?,period_end=?,cancel_at_period_end=1 WHERE id=?`, oldStart, oldEnd, cancellationID); err != nil {
		t.Fatal(err)
	}
	if err := cancelService.processBillingRenewals(ctx); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := cancelService.db.QueryRowContext(ctx, `SELECT state FROM billing_subscriptions WHERE id=?`, cancellationID).Scan(&state); err != nil || state != "CANCELLED" {
		t.Fatalf("period-end cancellation state=%q err=%v", state, err)
	}
}

func TestProcessBillingRenewalsIssuesInvoiceAndExpiresGrace(t *testing.T) {
	ctx := context.Background()
	service, _, _, subscriptionID := newBillingRenewalFixture(t, 1500)
	now := time.Now().UTC()
	oldStart := now.AddDate(0, -1, 0).Unix()
	oldEnd := now.Add(-time.Hour).Unix()
	if _, err := service.db.ExecContext(ctx, `UPDATE billing_subscriptions SET state='ACTIVE',period_start=?,period_end=? WHERE id=?`, oldStart, oldEnd, subscriptionID); err != nil {
		t.Fatal(err)
	}
	if err := service.processBillingRenewals(ctx); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := service.db.QueryRowContext(ctx, `SELECT state FROM billing_subscriptions WHERE id=?`, subscriptionID).Scan(&state); err != nil || state != "PAST_DUE" {
		t.Fatalf("renewal state=%q err=%v", state, err)
	}
	var invoiceCount int
	if err := service.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM billing_invoices WHERE subscription_id=?`, subscriptionID).Scan(&invoiceCount); err != nil || invoiceCount != 2 {
		t.Fatalf("renewal invoices=%d err=%v", invoiceCount, err)
	}
	if _, err := service.db.ExecContext(ctx, `UPDATE billing_invoices SET due_at=? WHERE subscription_id=?`, now.Add(-time.Second).Unix(), subscriptionID); err != nil {
		t.Fatal(err)
	}
	if err := service.processBillingRenewals(ctx); err != nil {
		t.Fatal(err)
	}
	if err := service.db.QueryRowContext(ctx, `SELECT state FROM billing_subscriptions WHERE id=?`, subscriptionID).Scan(&state); err != nil || state != "EXPIRED" {
		t.Fatalf("expired grace state=%q err=%v", state, err)
	}
}

func TestProcessBillingRenewalsMovesUnpaidActivationToGrace(t *testing.T) {
	ctx := context.Background()
	service, _, _, subscriptionID := newBillingRenewalFixture(t, 1500)
	if _, err := service.db.ExecContext(ctx, `UPDATE billing_invoices SET due_at=? WHERE subscription_id=?`, time.Now().UTC().Add(-time.Second).Unix(), subscriptionID); err != nil {
		t.Fatal(err)
	}
	if err := service.processBillingRenewals(ctx); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := service.db.QueryRowContext(ctx, `SELECT state FROM billing_subscriptions WHERE id=?`, subscriptionID).Scan(&state); err != nil || state != "PAST_DUE" {
		t.Fatalf("pending activation state=%q err=%v", state, err)
	}
}

func TestRunScheduledRejectsUnknownBillingTask(t *testing.T) {
	service, _, _, _ := newBillingRenewalFixture(t, 0)
	if err := service.RunScheduled(context.Background(), "not-a-billing-task"); err == nil {
		t.Fatal("unknown billing task was accepted")
	}
}
