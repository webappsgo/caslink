package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/server/store"
)

// advanceSubscriptionPeriodTx advances a successfully paid renewal exactly once.
// Invoice issuance and period advancement share the caller's transaction so
// reconciliation cannot observe a paid renewal with an old service period.
func (s *BillingService) advanceSubscriptionPeriodTx(ctx context.Context, tx *sql.Tx, subscriptionID, invoiceID string, now int64) error {
	var periodStart, periodEnd, issuedAt int64
	var cycle, state string
	err := tx.QueryRowContext(ctx, `SELECT b.period_start,b.period_end,b.cycle,b.state,i.issued_at FROM billing_subscriptions b JOIN billing_invoices i ON i.subscription_id=b.id WHERE b.id=? AND i.id=?`, subscriptionID, invoiceID).Scan(&periodStart, &periodEnd, &cycle, &state, &issuedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if issuedAt < periodEnd || (state != "ACTIVE" && state != "PAST_DUE" && state != "TRIALING") {
		return nil
	}
	nextEnd := nextBillingPeriod(periodEnd, cycle)
	result, err := tx.ExecContext(ctx, `UPDATE billing_subscriptions SET period_start=?,period_end=?,state='ACTIVE',updated_at=? WHERE id=? AND period_start=? AND period_end=? AND state IN ('ACTIVE','PAST_DUE','TRIALING')`, periodEnd, nextEnd, now, subscriptionID, periodStart, periodEnd)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed == 0 {
		return err
	}
	eventID, err := billingID()
	if err != nil {
		return err
	}
	key := "renewal-paid:" + subscriptionID + ":" + fmt.Sprint(periodEnd)
	_, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO billing_events(id,subscription_id,account_id,event_type,old_state,new_state,payload_json,idempotency_key,created_at) SELECT ?,id,account_id,'renewal_period_advanced',?,'ACTIVE',?, ?,? FROM billing_subscriptions WHERE id=?`, eventID, state, fmt.Sprintf("{\"invoice_id\":%q,\"period_start\":%d,\"period_end\":%d}", invoiceID, periodEnd, nextEnd), key, now, subscriptionID)
	return err
}

type billingRenewalRow struct {
	id, accountID, planID, state, cycle, currency string
	pendingPlanID, pendingPlanName                string
	periodStart, periodEnd, trialEnd, dueAt       int64
	cancelAtEnd                                   bool
	monthly, yearly                               int64
	pendingMonthly, pendingYearly                 int64
	graceDays                                     int
	planName                                      string
}

func (s *BillingService) processBillingRenewals(ctx context.Context) error {
	now := time.Now().UTC()
	queryCtx, cancelQuery := context.WithTimeout(ctx, 60*time.Second)
	defer cancelQuery()
	rows, err := s.db.QueryContext(queryCtx, `SELECT b.id,b.account_id,b.plan_id,b.state,b.cycle,b.currency,b.period_start,b.period_end,b.trial_end,b.cancel_at_period_end,p.monthly_minor,p.yearly_minor,p.grace_days,p.name,COALESCE((SELECT MAX(i.due_at) FROM billing_invoices i WHERE i.subscription_id=b.id),0),b.pending_plan_id,COALESCE(np.name,''),COALESCE(np.monthly_minor,0),COALESCE(np.yearly_minor,0) FROM billing_subscriptions b JOIN billing_plans p ON p.id=b.plan_id LEFT JOIN billing_plans np ON np.id=b.pending_plan_id WHERE b.state IN ('ACTIVE','TRIALING','PAST_DUE','PENDING_ACTIVATION') ORDER BY b.id`)
	if err != nil {
		return err
	}
	var subscriptions []billingRenewalRow
	for rows.Next() {
		var item billingRenewalRow
		if err := rows.Scan(&item.id, &item.accountID, &item.planID, &item.state, &item.cycle, &item.currency, &item.periodStart, &item.periodEnd, &item.trialEnd, &item.cancelAtEnd, &item.monthly, &item.yearly, &item.graceDays, &item.planName, &item.dueAt, &item.pendingPlanID, &item.pendingPlanName, &item.pendingMonthly, &item.pendingYearly); err != nil {
			return errors.Join(err, rows.Close())
		}
		subscriptions = append(subscriptions, item)
	}
	if err := rows.Err(); err != nil {
		return errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return err
	}
	var failures []error
	for _, sub := range subscriptions {
		if sub.cancelAtEnd && sub.periodEnd <= now.Unix() {
			if err := s.finishPeriodEndCancellation(ctx, sub, now.Unix()); err != nil {
				failures = append(failures, err)
			}
			continue
		}
		if sub.state == "PENDING_ACTIVATION" {
			if sub.dueAt > 0 && now.Unix() >= sub.dueAt {
				if err := s.markPendingActivationPastDue(ctx, sub, now.Unix()); err != nil {
					failures = append(failures, err)
				}
				continue
			}
			if err := s.retryPastDuePayment(ctx, sub, now); err != nil {
				failures = append(failures, err)
			}
			continue
		}
		if sub.state == "PAST_DUE" {
			if sub.dueAt > 0 && now.Unix() > sub.dueAt {
				if err := s.expirePastDueSubscription(ctx, sub, now.Unix()); err != nil {
					failures = append(failures, err)
				}
				continue
			}
			if err := s.retryPastDuePayment(ctx, sub, now); err != nil {
				failures = append(failures, err)
			}
			continue
		}
		if sub.periodEnd > now.Unix() {
			continue
		}
		if sub.pendingPlanID != "" {
			if err := s.applyPendingSubscriptionPlan(ctx, &sub, now.Unix()); err != nil {
				failures = append(failures, err)
				continue
			}
		}
		amount := sub.monthly
		if sub.cycle == "yearly" {
			amount = sub.yearly
		}
		if amount == 0 {
			if err := s.advanceFreeSubscription(ctx, sub, now.Unix()); err != nil {
				failures = append(failures, err)
			}
			continue
		}
		if err := s.issueRenewalInvoice(ctx, sub, amount, now); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func (s *BillingService) applyPendingSubscriptionPlan(ctx context.Context, sub *billingRenewalRow, now int64) error {
	if sub.pendingPlanID == "" {
		return nil
	}
	if err := s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE billing_subscriptions SET plan_id=pending_plan_id,pending_plan_id='',pending_change_at=0,updated_at=? WHERE id=? AND pending_plan_id=? AND period_end<=?`, now, sub.id, sub.pendingPlanID, now)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return ErrBillingConflict
		}
		return s.auditTx(ctx, tx, "system", "scheduler", "subscription.plan_change_applied", "subscription", sub.id, "", "success", "", "", fmt.Sprintf("billing:plan_change:%s:%s", sub.id, sub.pendingPlanID))
	}); err != nil {
		return err
	}
	sub.planID, sub.planName = sub.pendingPlanID, sub.pendingPlanName
	sub.monthly, sub.yearly = sub.pendingMonthly, sub.pendingYearly
	sub.pendingPlanID = ""
	return nil
}

// retryPastDuePayment attempts one idempotent off-session charge per enabled
// provider and scheduled attempt. An ambiguous network/provider result is
// recorded UNKNOWN and stops automatic retries until reconciliation.
func (s *BillingService) retryPastDuePayment(ctx context.Context, sub billingRenewalRow, now time.Time) error {
	var invoiceID, currency string
	var total, paid, credited int64
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.db.QueryRowContext(queryCtx, `SELECT id,currency,total_minor,paid_minor,credited_minor FROM billing_invoices WHERE subscription_id=? AND state NOT IN ('PAID','VOID','CREDITED') ORDER BY issued_at DESC,id DESC LIMIT 1`, sub.id).Scan(&invoiceID, &currency, &total, &paid, &credited)
	cancelQuery()
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	amount := total - paid - credited
	if amount <= 0 {
		return nil
	}
	resumed, err := s.resumeCreatingRecurringCharge(ctx, sub, invoiceID, currency, now)
	if err != nil {
		return err
	}
	if resumed {
		return nil
	}
	var unresolved int
	queryCtx, cancelQuery = context.WithTimeout(ctx, 5*time.Second)
	err = s.db.QueryRowContext(queryCtx, `SELECT COUNT(*) FROM billing_payment_attempts WHERE subscription_id=? AND invoice_id=? AND state IN ('CREATING','PENDING','UNKNOWN')`, sub.id, invoiceID).Scan(&unresolved)
	cancelQuery()
	if err != nil {
		return err
	}
	if unresolved > 0 {
		return nil
	}
	var failedAttempts int
	var firstFailure sql.NullInt64
	queryCtx, cancelQuery = context.WithTimeout(ctx, 5*time.Second)
	err = s.db.QueryRowContext(queryCtx, `SELECT COUNT(*),MIN(created_at) FROM billing_payment_attempts WHERE subscription_id=? AND invoice_id=? AND state='FAILED'`, sub.id, invoiceID).Scan(&failedAttempts, &firstFailure)
	cancelQuery()
	if err != nil {
		return err
	}
	attemptNumber, due := billingRetryAttempt(failedAttempts, firstFailure, now)
	if !due || attemptNumber == 5 {
		return nil
	}
	providers, err := s.ProvidersInPriorityOrder(ctx)
	if err != nil {
		return err
	}
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).Unix()
	type recurringCandidate struct {
		providerID string
		charger    billingRecurringCharger
		methodID   string
		encrypted  string
		testMode   bool
	}
	candidates := make([]recurringCandidate, 0, len(providers))
	for _, providerID := range providers {
		adapter := s.providers[providerID]
		charger, ok := adapter.(billingRecurringCharger)
		if !ok || !adapter.Capabilities().Recurring {
			continue
		}
		var methodID, encrypted string
		var testMode bool
		queryCtx, cancelQuery = context.WithTimeout(ctx, 15*time.Second)
		err = s.db.QueryRowContext(queryCtx, `SELECT m.id,m.provider_reference,p.test_mode FROM billing_payment_methods m JOIN billing_providers p ON p.id=m.provider_id WHERE m.account_id=? AND m.provider_id=? AND p.enabled=1 AND p.state='ACTIVE' ORDER BY m.is_default DESC,m.created_at DESC LIMIT 1`, sub.accountID, providerID).Scan(&methodID, &encrypted, &testMode)
		cancelQuery()
		if err == sql.ErrNoRows {
			continue
		}
		if err != nil {
			return err
		}
		candidates = append(candidates, recurringCandidate{providerID: providerID, charger: charger, methodID: methodID, encrypted: encrypted, testMode: testMode})
	}
	if len(candidates) == 0 {
		return s.recordRecurringUnavailable(ctx, sub, day)
	}
	selected := min(attemptNumber-1, len(candidates)-1)
	candidate := candidates[selected]
	providerID, charger, methodID, encrypted, testMode := candidate.providerID, candidate.charger, candidate.methodID, candidate.encrypted, candidate.testMode
	idem := fmt.Sprintf("billing:retry:%s:%d:%s:%s", sub.id, day, providerID, methodID)
	var attemptID, attemptState string
	queryCtx, cancelQuery = context.WithTimeout(ctx, 5*time.Second)
	lookupErr := s.db.QueryRowContext(queryCtx, `SELECT id,state FROM billing_payment_attempts WHERE idempotency_key=?`, idem).Scan(&attemptID, &attemptState)
	cancelQuery()
	if lookupErr == nil {
		if attemptState == "UNKNOWN" || attemptState == "SUCCEEDED" || attemptState == "PENDING" {
			return nil
		}
		if attemptState == "FAILED" {
			return nil
		}
		if attemptState != "CREATING" {
			return nil
		}
	} else if lookupErr != sql.ErrNoRows {
		return lookupErr
	} else {
		attemptID, err = billingID()
		if err != nil {
			return err
		}
		if txErr := s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO billing_payment_attempts(id,account_id,subscription_id,invoice_id,provider_id,amount_minor,currency,state,idempotency_key,created_at,updated_at) VALUES(?,?,?,?,?,?,?,'CREATING',?,?,?)`, attemptID, sub.accountID, sub.id, invoiceID, providerID, amount, currency, idem, now.Unix(), now.Unix())
			return err
		}); txErr != nil {
			return txErr
		}
	}
	plain, err := s.decryptStoredBillingValue(ctx, "billing_payment_methods", "provider_reference", methodID, encrypted)
	if err != nil {
		return err
	}
	customerID, paymentMethodID, ok := strings.Cut(string(plain), ":")
	if !ok || !strings.HasPrefix(customerID, "cus_") || !strings.HasPrefix(paymentMethodID, "pm_") {
		return ErrBillingInvalid
	}
	credentials, err := s.ProviderCredentials(ctx, providerID)
	if err != nil {
		return err
	}
	providerRef, chargeErr := charger.ChargeRecurring(ctx, BillingRecurringChargeRequest{AccountID: sub.accountID, InvoiceID: invoiceID, CustomerReference: customerID, PaymentMethodReference: paymentMethodID, AmountMinor: amount, Currency: currency, IdempotencyKey: idem}, credentials, testMode)
	if errors.Is(chargeErr, ErrBillingDeclined) {
		if _, err = s.writeExecContext(ctx, `UPDATE billing_payment_attempts SET state='FAILED',error_code='PAYMENT_DECLINED',updated_at=? WHERE id=? AND state='CREATING'`, now.Unix(), attemptID); err != nil {
			return err
		}
		return nil
	}
	if errors.Is(chargeErr, ErrBillingActionRequired) {
		if _, err = s.writeExecContext(ctx, `UPDATE billing_payment_attempts SET state='PENDING',provider_reference=?,error_code='CUSTOMER_ACTION_REQUIRED',updated_at=? WHERE id=? AND state='CREATING'`, providerRef, now.Unix(), attemptID); err != nil {
			return err
		}
		return nil
	}
	if chargeErr != nil {
		_, _ = s.writeExecContext(ctx, `UPDATE billing_payment_attempts SET state='UNKNOWN',error_code='PROVIDER_OUTCOME_UNKNOWN',updated_at=? WHERE id=? AND state='CREATING'`, now.Unix(), attemptID)
		return chargeErr
	}
	return s.recordRecurringChargeSuccess(ctx, sub, invoiceID, attemptID, providerID, providerRef, amount, now.Unix())
}

var billingRetryDayOffsets = [...]int{0, 1, 3, 5, 7}

func billingRetryAttempt(failedAttempts int, firstFailure sql.NullInt64, now time.Time) (int, bool) {
	next := failedAttempts + 1
	if next < 1 || next > len(billingRetryDayOffsets) {
		return 0, false
	}
	if failedAttempts == 0 {
		return next, true
	}
	if !firstFailure.Valid {
		return next, false
	}
	first := time.Unix(firstFailure.Int64, 0).UTC()
	due := first.AddDate(0, 0, billingRetryDayOffsets[next-1])
	return next, !now.Before(due)
}

func (s *BillingService) resumeCreatingRecurringCharge(ctx context.Context, sub billingRenewalRow, invoiceID, currency string, now time.Time) (bool, error) {
	var attemptID, providerID, key, methodID string
	var amount int64
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.db.QueryRowContext(queryCtx, `SELECT id,provider_id,idempotency_key,amount_minor FROM billing_payment_attempts WHERE subscription_id=? AND invoice_id=? AND state='CREATING' ORDER BY created_at LIMIT 1`, sub.id, invoiceID).Scan(&attemptID, &providerID, &key, &amount)
	cancelQuery()
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	idx := strings.LastIndexByte(key, ':')
	if idx < 0 {
		return false, ErrBillingConflict
	}
	methodID = key[idx+1:]
	adapter, ok := s.providers[providerID]
	if !ok || !adapter.Capabilities().Recurring {
		return false, ErrBillingUnsupported
	}
	charger, ok := adapter.(billingRecurringCharger)
	if !ok {
		return false, ErrBillingUnsupported
	}
	var encrypted string
	var testMode bool
	queryCtx, cancelQuery = context.WithTimeout(ctx, 15*time.Second)
	err = s.db.QueryRowContext(queryCtx, `SELECT m.provider_reference,p.test_mode FROM billing_payment_methods m JOIN billing_providers p ON p.id=m.provider_id WHERE m.id=? AND m.account_id=? AND m.provider_id=?`, methodID, sub.accountID, providerID).Scan(&encrypted, &testMode)
	cancelQuery()
	if err != nil {
		return false, err
	}
	plain, err := s.decryptStoredBillingValue(ctx, "billing_payment_methods", "provider_reference", methodID, encrypted)
	if err != nil {
		return false, err
	}
	customerID, paymentMethodID, ok := strings.Cut(string(plain), ":")
	if !ok {
		return false, ErrBillingInvalid
	}
	credentials, err := s.ProviderCredentials(ctx, providerID)
	if err != nil {
		return false, err
	}
	providerRef, chargeErr := charger.ChargeRecurring(ctx, BillingRecurringChargeRequest{AccountID: sub.accountID, InvoiceID: invoiceID, CustomerReference: customerID, PaymentMethodReference: paymentMethodID, AmountMinor: amount, Currency: currency, IdempotencyKey: key}, credentials, testMode)
	if errors.Is(chargeErr, ErrBillingDeclined) {
		_, err = s.writeExecContext(ctx, `UPDATE billing_payment_attempts SET state='FAILED',error_code='PAYMENT_DECLINED',updated_at=? WHERE id=? AND state='CREATING'`, now.Unix(), attemptID)
		return true, err
	}
	if errors.Is(chargeErr, ErrBillingActionRequired) {
		_, err = s.writeExecContext(ctx, `UPDATE billing_payment_attempts SET state='PENDING',provider_reference=?,error_code='CUSTOMER_ACTION_REQUIRED',updated_at=? WHERE id=? AND state='CREATING'`, providerRef, now.Unix(), attemptID)
		return true, err
	}
	if chargeErr != nil {
		_, _ = s.writeExecContext(ctx, `UPDATE billing_payment_attempts SET state='UNKNOWN',error_code='PROVIDER_OUTCOME_UNKNOWN',updated_at=? WHERE id=? AND state='CREATING'`, now.Unix(), attemptID)
		return true, chargeErr
	}
	return true, s.recordRecurringChargeSuccess(ctx, sub, invoiceID, attemptID, providerID, providerRef, amount, now.Unix())
}

func (s *BillingService) recordRecurringUnavailable(ctx context.Context, sub billingRenewalRow, day int64) error {
	return s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		var err error
		key := fmt.Sprintf("billing:recurring-unavailable:%s:%d", sub.id, day)
		eventID, err := billingID()
		if err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO billing_events(id,subscription_id,account_id,event_type,old_state,new_state,payload_json,idempotency_key,created_at) VALUES(?,?,?,?,?,?,?, ?,?)`, eventID, sub.id, sub.accountID, "renewal.recurring_unsupported", sub.state, sub.state, `{"code":"RECURRING_CHARGE_UNAVAILABLE"}`, key, day)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed == 1 {
			if err = s.auditTx(ctx, tx, "system", "scheduler", "renewal.recurring_unsupported", "subscription", sub.id, "", "failure", "RECURRING_CHARGE_UNAVAILABLE", "", key); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *BillingService) recordRecurringChargeSuccess(ctx context.Context, sub billingRenewalRow, invoiceID, attemptID, providerID, providerRef string, amount, now int64) error {
	return s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		var err error
		var total, paid, credited int64
		var state string
		if err = tx.QueryRowContext(ctx, `SELECT total_minor,paid_minor,credited_minor,state FROM billing_invoices WHERE id=? AND account_id=?`, invoiceID, sub.accountID).Scan(&total, &paid, &credited, &state); err != nil {
			return err
		}
		if amount <= 0 || amount > total-paid-credited {
			return ErrBillingConflict
		}
		result, err := tx.ExecContext(ctx, `UPDATE billing_payment_attempts SET state='SUCCEEDED',provider_reference=?,updated_at=? WHERE id=? AND state='CREATING'`, providerRef, now, attemptID)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return ErrBillingConflict
		}
		nextPaid := paid + amount
		nextState := "PARTIAL"
		if nextPaid+credited >= total {
			nextState = "PAID"
		}
		result, err = tx.ExecContext(ctx, `UPDATE billing_invoices SET paid_minor=?,state=? WHERE id=? AND paid_minor=? AND credited_minor=?`, nextPaid, nextState, invoiceID, paid, credited)
		if err != nil {
			return err
		}
		changed, err = result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return ErrBillingConflict
		}
		if nextState == "PAID" {
			if _, err = tx.ExecContext(ctx, `UPDATE billing_subscriptions SET state='ACTIVE',updated_at=? WHERE id=? AND state IN ('PAST_DUE','PENDING_ACTIVATION')`, now, sub.id); err != nil {
				return err
			}
			if err = s.advanceSubscriptionPeriodTx(ctx, tx, sub.id, invoiceID, now); err != nil {
				return err
			}
		}
		if err = s.auditTx(ctx, tx, "system", providerID, "payment.recurring_recorded", "invoice", invoiceID, providerID, "success", "", "", fmt.Sprintf("renewal-charge:%s:%s", sub.id, attemptID)); err != nil {
			return err
		}
		return nil
	})
}

func (s *BillingService) issueRenewalInvoice(ctx context.Context, sub billingRenewalRow, amount int64, now time.Time) error {
	return s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		var err error
		key := fmt.Sprintf("billing:renewal:%s:%d", sub.id, sub.periodEnd)
		eventID, err := billingID()
		if err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO billing_events(id,subscription_id,account_id,event_type,old_state,new_state,payload_json,idempotency_key,created_at) VALUES(?,?,?,?,?,?,?,?,?)`, eventID, sub.id, sub.accountID, "subscription.renewal_invoice", "", sub.state, "{}", key, now.Unix())
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed == 0 {
			return nil
		}
		cycleEnd := time.Unix(sub.periodEnd, 0).UTC().AddDate(0, 0, max(sub.graceDays, 1)).Unix()
		if err = s.createSubscriptionInvoiceTx(ctx, tx, BillingSubscription{ID: sub.id, AccountID: sub.accountID, PlanID: sub.planID, State: sub.state, Cycle: sub.cycle, Currency: sub.currency, PeriodStart: sub.periodStart, PeriodEnd: sub.periodEnd}, sub.planName, amount, cycleEnd, key); err != nil {
			return err
		}
		if sub.state == "TRIALING" {
			if err = s.transitionBillingSubscriptionTx(ctx, tx, sub.id, sub.accountID, "TRIALING", "ACTIVE", "trial.ended", key+":trial-ended", now.Unix()); err != nil {
				return err
			}
			sub.state = "ACTIVE"
		}
		if err = s.transitionBillingSubscriptionTx(ctx, tx, sub.id, sub.accountID, sub.state, "PAST_DUE", "renewal.payment_due", key+":past-due", now.Unix()); err != nil {
			return err
		}
		if err = s.queueBillingNotificationTx(ctx, tx, sub.accountID, "invoice_issued", "renewal", key+":invoice-notice", now.Unix()); err != nil {
			return err
		}
		if err = s.queueBillingNotificationTx(ctx, tx, sub.accountID, "grace_started", "renewal", key+":grace-notice", now.Unix()); err != nil {
			return err
		}
		if err = s.auditTx(ctx, tx, "system", "scheduler", "renewal.auto_charge_unsupported", "subscription", sub.id, "", "failure", "RECURRING_CHARGE_UNSUPPORTED", "", key); err != nil {
			return err
		}
		return nil
	})
}

func (s *BillingService) finishPeriodEndCancellation(ctx context.Context, sub billingRenewalRow, now int64) error {
	return s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		var err error
		key := fmt.Sprintf("billing:period_end_cancel:%s:%d", sub.id, sub.periodEnd)
		if err = s.transitionBillingSubscriptionTx(ctx, tx, sub.id, sub.accountID, sub.state, "CANCELLED", "period_end_cancellation", key, now); err != nil {
			return err
		}
		if err = s.queueBillingNotificationTx(ctx, tx, sub.accountID, "cancellation", "period-end", key+":notice", now); err != nil {
			return err
		}
		return nil
	})
}

func (s *BillingService) expirePastDueSubscription(ctx context.Context, sub billingRenewalRow, now int64) error {
	return s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		var err error
		key := fmt.Sprintf("billing:grace_expired:%s:%d", sub.id, sub.dueAt)
		if err = s.transitionBillingSubscriptionTx(ctx, tx, sub.id, sub.accountID, "PAST_DUE", "EXPIRED", "grace.expired", key, now); err != nil {
			return err
		}
		if err = s.queueBillingNotificationTx(ctx, tx, sub.accountID, "service_suspended", "grace-expired", key+":notice", now); err != nil {
			return err
		}
		return nil
	})
}

func (s *BillingService) markPendingActivationPastDue(ctx context.Context, sub billingRenewalRow, now int64) error {
	return s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		var err error
		key := fmt.Sprintf("billing:activation_due:%s:%d", sub.id, sub.dueAt)
		if err = s.transitionBillingSubscriptionTx(ctx, tx, sub.id, sub.accountID, "PENDING_ACTIVATION", "PAST_DUE", "activation.payment_due", key, now); err != nil {
			return err
		}
		if err = s.queueBillingNotificationTx(ctx, tx, sub.accountID, "payment_failure", "initial-invoice", key+":notice", now); err != nil {
			return err
		}
		return nil
	})
}

func (s *BillingService) advanceFreeSubscription(ctx context.Context, sub billingRenewalRow, now int64) error {
	return s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		var err error
		if sub.state == "TRIALING" {
			key := fmt.Sprintf("billing:free_trial_ended:%s:%d", sub.id, sub.periodEnd)
			if err = s.transitionBillingSubscriptionTx(ctx, tx, sub.id, sub.accountID, "TRIALING", "ACTIVE", "trial.ended.free", key, now); err != nil {
				return err
			}
		}
		next := nextBillingPeriod(sub.periodEnd, sub.cycle)
		key := fmt.Sprintf("billing:free_period:%s:%d", sub.id, sub.periodEnd)
		result, err := tx.ExecContext(ctx, `UPDATE billing_subscriptions SET period_start=?,period_end=?,trial_end=0,updated_at=? WHERE id=? AND period_end=? AND state='ACTIVE'`, sub.periodEnd, next, now, sub.id, sub.periodEnd)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return ErrBillingConflict
		}
		if err = s.auditTx(ctx, tx, "system", "scheduler", "subscription.renewed_free", "subscription", sub.id, "", "success", "", "", key); err != nil {
			return err
		}
		return nil
	})
}

func nextBillingPeriod(start int64, cycle string) int64 {
	date := time.Unix(start, 0).UTC()
	if cycle == "yearly" {
		return date.AddDate(1, 0, 0).Unix()
	}
	return date.AddDate(0, 1, 0).Unix()
}

func (s *BillingService) transitionBillingSubscriptionTx(ctx context.Context, tx *sql.Tx, id, accountID, from, to, event, key string, now int64) error {
	var existing int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM billing_events WHERE idempotency_key=?`, key).Scan(&existing); err != nil {
		return err
	}
	if existing > 0 {
		return nil
	}
	if !billingSubscriptionTransitions[from][to] {
		return ErrBillingConflict
	}
	result, err := tx.ExecContext(ctx, `UPDATE billing_subscriptions SET state=?,cancel_at_period_end=CASE WHEN ?='CANCELLED' THEN 0 ELSE cancel_at_period_end END,cancelled_at=CASE WHEN ?='CANCELLED' THEN ? ELSE cancelled_at END,updated_at=? WHERE id=? AND state=?`, to, to, to, now, now, id, from)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrBillingConflict
	}
	eventID, err := billingID()
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO billing_events(id,subscription_id,account_id,event_type,old_state,new_state,payload_json,idempotency_key,created_at) VALUES(?,?,?,?,?,?, '{}',?,?)`, eventID, id, accountID, event, from, to, key, now); err != nil {
		return err
	}
	return s.auditTx(ctx, tx, "system", "scheduler", "subscription.state_changed", "subscription", id, "", "success", "", "", key)
}

func (s *BillingService) queueBillingNotificationTx(ctx context.Context, tx *sql.Tx, accountID, event, reference, key string, now int64) error {
	if event == "" || accountID == "" || key == "" {
		return ErrBillingInvalid
	}
	id, err := billingID()
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO billing_notification_events(id,account_id,event_type,reference,idempotency_key,state,created_at) VALUES(?,?,?,?,?,'PENDING',?)`, id, accountID, event, reference, key, now)
	return err
}

func (s *BillingService) deliverBillingNotifications(ctx context.Context, limit int) error {
	if s.notifier == nil {
		return nil
	}
	if limit < 1 || limit > 500 {
		limit = 100
	}
	queryCtx, cancelQuery := context.WithTimeout(ctx, 60*time.Second)
	defer cancelQuery()
	rows, err := s.db.QueryContext(queryCtx, `SELECT n.id,a.email,a.locale,n.event_type,n.reference FROM billing_notification_events n JOIN billing_accounts a ON a.id=n.account_id WHERE n.state='PENDING' ORDER BY n.created_at,n.id LIMIT ?`, limit)
	if err != nil {
		return err
	}
	type item struct{ id, email, locale, event, reference string }
	var pending []item
	for rows.Next() {
		var row item
		if err := rows.Scan(&row.id, &row.email, &row.locale, &row.event, &row.reference); err != nil {
			return errors.Join(err, rows.Close())
		}
		pending = append(pending, row)
	}
	if err := rows.Err(); err != nil {
		return errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return err
	}
	var failures []error
	for _, row := range pending {
		if row.email == "" {
			_, err = s.writeExecContext(ctx, `UPDATE billing_notification_events SET state='SKIPPED',delivered_at=? WHERE id=? AND state='PENDING'`, nowUnix(), row.id)
			if err != nil {
				failures = append(failures, err)
			}
			continue
		}
		if err = s.notifier(ctx, row.email, row.locale, row.event, row.reference); err != nil {
			_, _ = s.writeExecContext(ctx, `UPDATE billing_notification_events SET attempts=attempts+1 WHERE id=? AND state='PENDING'`, row.id)
			failures = append(failures, fmt.Errorf("billing notification %s failed", row.event))
			continue
		}
		if _, err = s.writeExecContext(ctx, `UPDATE billing_notification_events SET state='DELIVERED',attempts=attempts+1,delivered_at=? WHERE id=? AND state='PENDING'`, nowUnix(), row.id); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func (s *BillingService) processManualRenewalNotices(ctx context.Context) error {
	return s.queueRenewalWindowNotices(ctx, true)
}
func (s *BillingService) processSubscriptionNotices(ctx context.Context) error {
	return s.queueRenewalWindowNotices(ctx, false)
}

func (s *BillingService) queueRenewalWindowNotices(ctx context.Context, manual bool) error {
	now := time.Now().UTC()
	start := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).Unix()
	type row struct {
		id, account, state, cycle string
		periodEnd, trialEnd       int64
		cancel                    bool
		grace                     int
		due                       int64
	}
	return s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT b.id,b.account_id,b.state,b.cycle,b.period_end,b.trial_end,b.cancel_at_period_end,COALESCE(p.grace_days,7),COALESCE((SELECT MAX(i.due_at) FROM billing_invoices i WHERE i.subscription_id=b.id),0) FROM billing_subscriptions b JOIN billing_plans p ON p.id=b.plan_id WHERE b.state IN ('TRIALING','ACTIVE','PAST_DUE') ORDER BY b.id`)
		if err != nil {
			return err
		}
		var items []row
		for rows.Next() {
			var x row
			if err := rows.Scan(&x.id, &x.account, &x.state, &x.cycle, &x.periodEnd, &x.trialEnd, &x.cancel, &x.grace, &x.due); err != nil {
				return errors.Join(err, rows.Close())
			}
			items = append(items, x)
		}
		if err := rows.Err(); err != nil {
			return errors.Join(err, rows.Close())
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, x := range items {
			event := ""
			target := time.Unix(x.periodEnd, 0).UTC()
			target = time.Date(target.Year(), target.Month(), target.Day(), 0, 0, 0, 0, time.UTC)
			days := int((target.Unix() - start) / 86400)
			if x.state == "PAST_DUE" {
				event = "payment_failure"
			} else if manual {
				switch days {
				case 14, 7, 3, 0:
					event = "renewal_upcoming"
				}
			} else if x.cycle == "yearly" && days == 30 {
				event = "renewal_upcoming"
			} else if x.cycle == "monthly" && days == 7 {
				event = "renewal_upcoming"
			} else if days == 1 {
				event = "renewal_upcoming"
			}
			if !manual && x.state == "TRIALING" && x.trialEnd > 0 {
				trial := time.Unix(x.trialEnd, 0).UTC()
				trial = time.Date(trial.Year(), trial.Month(), trial.Day(), 0, 0, 0, 0, time.UTC)
				if int((trial.Unix()-start)/86400) == 3 {
					event = "trial_ending"
				}
			}
			if event == "" {
				continue
			}
			key := fmt.Sprintf("billing:notice:%t:%s:%s:%d", manual, x.id, event, start)
			if err := s.queueBillingNotificationTx(ctx, tx, x.account, event, event, key, now.Unix()); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *BillingService) aggregateUsageWindow(ctx context.Context, kind string) error {
	now := time.Now().UTC()
	var start, end int64
	switch kind {
	case "hourly":
		h := now.Truncate(time.Hour).Add(-time.Hour)
		start, end = h.Unix(), h.Add(time.Hour).Unix()
	case "daily":
		d := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, -1)
		start, end = d.Unix(), d.AddDate(0, 0, 1).Unix()
	case "weekly":
		d := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
		d = d.AddDate(0, 0, -((int(d.Weekday())+6)%7)-7)
		start, end = d.Unix(), d.AddDate(0, 0, 7).Unix()
	case "monthly":
		d := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, -1, 0)
		start, end = d.Unix(), d.AddDate(0, 1, 0).Unix()
	default:
		return ErrBillingInvalid
	}
	return s.aggregateUsagePeriod(ctx, kind, start, end)
}

func (s *BillingService) aggregateUsagePeriod(ctx context.Context, kind string, start, end int64) error {
	type value struct {
		account, meter string
		sum            int64
	}
	return s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT account_id,meter_id,COALESCE(SUM(value_micros),0) FROM billing_usage_records WHERE created_at>=? AND created_at<? GROUP BY account_id,meter_id ORDER BY account_id,meter_id`, start, end)
		if err != nil {
			return err
		}
		var values []value
		for rows.Next() {
			var v value
			if err := rows.Scan(&v.account, &v.meter, &v.sum); err != nil {
				return errors.Join(err, rows.Close())
			}
			values = append(values, v)
		}
		if err := rows.Err(); err != nil {
			return errors.Join(err, rows.Close())
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, v := range values {
			key := fmt.Sprintf("usage:%s:%s:%s:%d:%d", kind, v.account, v.meter, start, end)
			id, err := billingID()
			if err != nil {
				return err
			}
			if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO billing_usage_snapshots(id,account_id,meter_id,period_kind,period_start,period_end,value_micros,created_at,idempotency_key) VALUES(?,?,?,?,?,?,?,?,?)`, id, v.account, v.meter, kind, start, end, v.sum, nowUnix(), key); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *BillingService) aggregateCustomUsagePeriods(ctx context.Context) error {
	type row struct {
		account, meter    string
		start, end, value int64
	}
	return s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT account_id,meter_id,period_start,period_end,COALESCE(SUM(value_micros),0) FROM billing_usage_records GROUP BY account_id,meter_id,period_start,period_end ORDER BY account_id,meter_id,period_start,period_end`)
		if err != nil {
			return err
		}
		var values []row
		for rows.Next() {
			var x row
			if err := rows.Scan(&x.account, &x.meter, &x.start, &x.end, &x.value); err != nil {
				return errors.Join(err, rows.Close())
			}
			values = append(values, x)
		}
		if err := rows.Err(); err != nil {
			return errors.Join(err, rows.Close())
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, x := range values {
			key := fmt.Sprintf("usage:custom:%s:%s:%d:%d", x.account, x.meter, x.start, x.end)
			id, err := billingID()
			if err != nil {
				return err
			}
			if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO billing_usage_snapshots(id,account_id,meter_id,period_kind,period_start,period_end,value_micros,created_at,idempotency_key) VALUES(?,?,?,?,?,?,?,?,?)`, id, x.account, x.meter, "custom", x.start, x.end, x.value, nowUnix(), key); err != nil {
				return err
			}
		}
		return nil
	})
}
