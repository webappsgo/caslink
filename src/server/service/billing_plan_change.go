package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/server/store"
)

type SubscriptionPlanChange struct {
	PlanID           string `json:"plan_id"`
	Effective        string `json:"effective,omitempty"`
	ConfirmDowngrade bool   `json:"confirm_downgrade,omitempty"`
}

// ChangeSubscriptionPlan applies or queues a customer-authorized plan change.
func (s *BillingService) ChangeSubscriptionPlan(ctx context.Context, id string, change SubscriptionPlanChange, actorID, ip, idem string) (BillingSubscription, error) {
	var subscription BillingSubscription
	err := s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		var err error
		subscription, err = s.changeSubscriptionPlanTx(ctx, tx, id, change, actorID, ip, idem)
		return err
	})
	return subscription, err
}

func (s *BillingService) changeSubscriptionPlanTx(ctx context.Context, tx *sql.Tx, id string, change SubscriptionPlanChange, actorID, ip, idem string) (BillingSubscription, error) {
	id, change.PlanID, change.Effective, idem = strings.TrimSpace(id), strings.TrimSpace(change.PlanID), strings.ToLower(strings.TrimSpace(change.Effective)), strings.TrimSpace(idem)
	if id == "" || change.PlanID == "" || idem == "" {
		return BillingSubscription{}, ErrBillingInvalid
	}
	if change.Effective == "" {
		change.Effective = "immediate"
	}
	if change.Effective != "immediate" && change.Effective != "period_end" {
		return BillingSubscription{}, ErrBillingInvalid
	}
	var sub BillingSubscription
	var err error
	var currentPrice, targetPrice int64
	var targetName, targetCurrency string
	var active int
	var existingSubscriptionID, existingPayload string
	err = tx.QueryRowContext(ctx, `SELECT b.id,b.account_id,b.plan_id,b.state,b.cycle,b.currency,b.period_start,b.period_end,b.trial_end,b.cancel_at_period_end,b.pending_plan_id,b.pending_change_at,CASE b.cycle WHEN 'yearly' THEN p.yearly_minor ELSE p.monthly_minor END FROM billing_subscriptions b JOIN billing_plans p ON p.id=b.plan_id WHERE b.id=?`, id).Scan(&sub.ID, &sub.AccountID, &sub.PlanID, &sub.State, &sub.Cycle, &sub.Currency, &sub.PeriodStart, &sub.PeriodEnd, &sub.TrialEnd, &sub.CancelAtPeriodEnd, &sub.PendingPlanID, &sub.PendingChangeAt, &currentPrice)
	if errors.Is(err, sql.ErrNoRows) {
		return sub, ErrBillingNotFound
	}
	if err != nil {
		return sub, err
	}
	err = tx.QueryRowContext(ctx, `SELECT subscription_id,payload_json FROM billing_events WHERE idempotency_key=?`, idem).Scan(&existingSubscriptionID, &existingPayload)
	if err == nil {
		var prior struct {
			PlanID    string `json:"plan_id"`
			Effective string `json:"effective"`
		}
		if existingSubscriptionID != id || json.Unmarshal([]byte(existingPayload), &prior) != nil || prior.PlanID != change.PlanID || prior.Effective != change.Effective {
			return sub, ErrBillingConflict
		}
		return sub, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return sub, err
	}
	if sub.State != "ACTIVE" && sub.State != "TRIALING" {
		return sub, ErrBillingConflict
	}
	if sub.CancelAtPeriodEnd || sub.PendingPlanID != "" {
		return sub, ErrBillingConflict
	}
	err = tx.QueryRowContext(ctx, `SELECT name,currency,active,CASE ? WHEN 'yearly' THEN yearly_minor ELSE monthly_minor END FROM billing_plans WHERE id=? AND visibility IN ('public','authenticated')`, sub.Cycle, change.PlanID).Scan(&targetName, &targetCurrency, &active, &targetPrice)
	if errors.Is(err, sql.ErrNoRows) {
		return sub, ErrBillingNotFound
	}
	if err != nil {
		return sub, err
	}
	if active != 1 || targetCurrency != sub.Currency {
		return sub, ErrBillingConflict
	}
	if change.PlanID == sub.PlanID {
		return sub, ErrBillingInvalid
	}
	isDowngrade := targetPrice < currentPrice
	if isDowngrade && (change.Effective != "period_end" || !change.ConfirmDowngrade) {
		return sub, ErrBillingInvalid
	}
	if isDowngrade {
		change.Effective = "period_end"
	}
	now := time.Now().UTC().Unix()
	var eventType string
	if change.Effective == "period_end" {
		_, err = tx.ExecContext(ctx, `UPDATE billing_subscriptions SET pending_plan_id=?,pending_change_at=?,updated_at=? WHERE id=? AND pending_plan_id=''`, change.PlanID, sub.PeriodEnd, now, id)
		if err != nil {
			return sub, err
		}
		sub.PendingPlanID, sub.PendingChangeAt = change.PlanID, sub.PeriodEnd
		eventType = "subscription.plan_change_scheduled"
	} else {
		if targetPrice < currentPrice {
			return sub, ErrBillingInvalid
		}
		remaining := sub.PeriodEnd - now
		period := sub.PeriodEnd - sub.PeriodStart
		if remaining < 0 {
			remaining = 0
		}
		if remaining > period {
			remaining = period
		}
		prorated := prorateMinorUnits(targetPrice-currentPrice, remaining, period)
		if prorated > 0 {
			if err = s.createSubscriptionInvoiceTx(ctx, tx, sub, targetName+" plan change", prorated, now, idem); err != nil {
				return sub, err
			}
		}
		if _, err = tx.ExecContext(ctx, `UPDATE billing_subscriptions SET plan_id=?,updated_at=? WHERE id=? AND plan_id=?`, change.PlanID, now, id, sub.PlanID); err != nil {
			return sub, err
		}
		sub.PlanID = change.PlanID
		eventType = "subscription.plan_changed"
	}
	payloadJSON, err := json.Marshal(map[string]string{"effective": change.Effective, "plan_id": change.PlanID})
	if err != nil {
		return sub, err
	}
	eventID, err := billingID()
	if err != nil {
		return sub, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO billing_events(id,subscription_id,account_id,event_type,old_state,new_state,payload_json,idempotency_key,created_at) VALUES(?,?,?,?,?,?,?,?,?)`, eventID, id, sub.AccountID, eventType, sub.State, sub.State, string(payloadJSON), idem, now); err != nil {
		return sub, err
	}
	if err = s.auditTx(ctx, tx, "user", actorID, eventType, "subscription", id, "", "success", "", ip, idem); err != nil {
		return sub, err
	}
	return sub, nil
}

func prorateMinorUnits(amount, remaining, period int64) int64 {
	if amount <= 0 || remaining <= 0 || period <= 0 {
		return 0
	}
	numerator := new(big.Int).Mul(big.NewInt(amount), big.NewInt(remaining))
	numerator.Quo(numerator, big.NewInt(period))
	if !numerator.IsInt64() {
		return 0
	}
	return numerator.Int64()
}
