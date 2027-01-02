package service

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/server/store"
)

type storedBillingWebhook struct {
	id, provider, eventID, eventType, ciphertext string
	attempts                                     int
}

type billingPaymentEvent struct {
	invoiceID       string
	references      []string
	amount          int64
	currency        string
	succeeded       bool
	failed          bool
	setupCheckout   bool
	setupSucceeded  bool
	setupFailed     bool
	setupIntentID   string
	setupID         string
	customerID      string
	paymentMethodID string
	refundReference string
}

// ProcessWebhookEvents retries durable verified events. Each state mutation is
// idempotent and shares a transaction with the event's processed marker.
func (s *BillingService) ProcessWebhookEvents(ctx context.Context) error {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 60*time.Second)
	defer cancelQuery()
	rows, err := s.db.QueryContext(queryCtx, `SELECT id,provider_id,provider_event_id,event_type,payload_ciphertext,attempts FROM billing_webhook_events WHERE state IN ('RECEIVED','RETRY') AND attempts<10 ORDER BY received_at,id LIMIT 100`)
	if err != nil {
		return err
	}
	items := make([]storedBillingWebhook, 0)
	for rows.Next() {
		var item storedBillingWebhook
		if err := rows.Scan(&item.id, &item.provider, &item.eventID, &item.eventType, &item.ciphertext, &item.attempts); err != nil {
			return errors.Join(err, rows.Close())
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return err
	}
	var failures []error
	for _, item := range items {
		plain, err := s.decryptStoredBillingValue(ctx, "billing_webhook_events", "payload_ciphertext", item.id, item.ciphertext)
		if err == nil {
			err = s.applyWebhookEvent(ctx, item, plain)
		}
		if err != nil {
			state := "RETRY"
			if item.attempts+1 >= 10 {
				state = "FAILED"
			}
			if _, updateErr := s.writeExecContext(ctx, `UPDATE billing_webhook_events SET state=?,attempts=attempts+1,last_error_code='PROCESSING_FAILED' WHERE id=? AND state IN ('RECEIVED','RETRY')`, state, item.id); updateErr != nil {
				failures = append(failures, updateErr)
			}
			failures = append(failures, fmt.Errorf("process billing event %s: %w", item.eventID, err))
		}
	}
	return errors.Join(failures...)
}

func (s *BillingService) applyWebhookEvent(ctx context.Context, item storedBillingWebhook, payload []byte) error {
	event, err := parseBillingPaymentEvent(item.provider, item.eventType, payload)
	if err != nil {
		return err
	}
	return s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		var webhookState string
		if err := tx.QueryRowContext(ctx, `SELECT state FROM billing_webhook_events WHERE id=?`, item.id).Scan(&webhookState); err != nil {
			return err
		}
		if webhookState == "PROCESSED" {
			return nil
		}
		if webhookState != "RECEIVED" && webhookState != "RETRY" {
			return ErrBillingConflict
		}
		if event.setupCheckout || event.setupSucceeded || event.setupFailed {
			if event.setupCheckout {
				result, err := tx.ExecContext(ctx, `UPDATE billing_payment_method_setups SET setup_intent_reference=?,updated_at=? WHERE provider_id=? AND checkout_reference=? AND customer_reference=? AND state='PENDING'`, event.setupIntentID, nowUnix(), item.provider, event.references[0], event.customerID)
				if err != nil {
					return err
				}
				changed, err := result.RowsAffected()
				if err != nil {
					return err
				}
				if changed != 1 {
					return ErrBillingNotFound
				}
			} else {
				var setupID, accountID, expectedCustomer string
				if event.setupID != "" {
					err = tx.QueryRowContext(ctx, `SELECT id,account_id,customer_reference FROM billing_payment_method_setups WHERE provider_id=? AND id=? AND state='PENDING'`, item.provider, event.setupID).Scan(&setupID, &accountID, &expectedCustomer)
				} else {
					err = tx.QueryRowContext(ctx, `SELECT id,account_id,customer_reference FROM billing_payment_method_setups WHERE provider_id=? AND setup_intent_reference=? AND state='PENDING'`, item.provider, event.setupIntentID).Scan(&setupID, &accountID, &expectedCustomer)
				}
				if err == sql.ErrNoRows {
					return ErrBillingNotFound
				} else if err != nil {
					return err
				}
				if expectedCustomer == "" || event.customerID != expectedCustomer {
					return ErrBillingConflict
				}
				if event.setupSucceeded {
					if !strings.HasPrefix(event.paymentMethodID, "pm_") {
						return ErrBillingInvalid
					}
					encrypted, err := appcrypto.EncryptGCM(s.encryptionKeySnapshot(), []byte(event.customerID+":"+event.paymentMethodID))
					if err != nil {
						return err
					}
					methodID, err := billingID()
					if err != nil {
						return err
					}
					if _, err = tx.ExecContext(ctx, `INSERT INTO billing_payment_methods(id,account_id,provider_id,provider_reference,method_type,display_label,is_default,created_at) VALUES(?,?,'stripe',?,'card','Card',0,?)`, methodID, accountID, encrypted, nowUnix()); err != nil {
						return err
					}
					if _, err = tx.ExecContext(ctx, `UPDATE billing_payment_method_setups SET state='COMPLETED',updated_at=? WHERE id=? AND state='PENDING'`, nowUnix(), setupID); err != nil {
						return err
					}
					if err = s.auditTx(ctx, tx, "system", "stripe", "payment_method.setup_completed", "payment_method", methodID, "stripe", "success", "", "", item.eventID); err != nil {
						return err
					}
				} else {
					if _, err := tx.ExecContext(ctx, `UPDATE billing_payment_method_setups SET state='FAILED',updated_at=? WHERE id=? AND state='PENDING'`, nowUnix(), setupID); err != nil {
						return err
					}
				}
			}
			if _, err := tx.ExecContext(ctx, `UPDATE billing_webhook_events SET state='PROCESSED',attempts=attempts+1,last_error_code='',processed_at=? WHERE id=? AND state IN ('RECEIVED','RETRY')`, nowUnix(), item.id); err != nil {
				return err
			}
			return nil
		}
		if event.succeeded || event.failed {
			if len(event.references) == 0 {
				return ErrBillingNotFound
			}
			var priorState string
			priorErr := tx.QueryRowContext(ctx, `SELECT state FROM billing_payment_attempts WHERE provider_id=? AND provider_reference IN (`+billingSQLPlaceholders(len(event.references))+`) ORDER BY updated_at DESC LIMIT 1`, append([]any{item.provider}, stringArgs(event.references)...)...).Scan(&priorState)
			if priorErr == nil {
				if (event.succeeded && priorState == "SUCCEEDED") || (event.failed && priorState == "FAILED") {
					if _, err := tx.ExecContext(ctx, `UPDATE billing_webhook_events SET state='PROCESSED',attempts=attempts+1,last_error_code='',processed_at=? WHERE id=? AND state IN ('RECEIVED','RETRY')`, nowUnix(), item.id); err != nil {
						return err
					}
					return nil
				}
			} else if priorErr != sql.ErrNoRows {
				return priorErr
			}
		}
		if event.succeeded {
			var invoiceID, accountID, subscriptionID, currency, attemptID string
			var total, paid, invoiceAmount int64
			query := `SELECT p.invoice_id,p.account_id,p.subscription_id,p.currency,p.id,p.amount_minor,i.total_minor,i.paid_minor FROM billing_payment_attempts p JOIN billing_invoices i ON i.id=p.invoice_id WHERE p.provider_id=? AND p.state IN ('PENDING','CREATING') AND p.provider_reference IN (` + billingSQLPlaceholders(len(event.references)) + `)`
			args := []any{item.provider}
			for _, reference := range event.references {
				args = append(args, reference)
			}
			if event.invoiceID != "" {
				query += " AND p.invoice_id=?"
				args = append(args, event.invoiceID)
			}
			query += " ORDER BY p.updated_at DESC,p.id LIMIT 1"
			if len(args) == 1 {
				return ErrBillingNotFound
			}
			if err := tx.QueryRowContext(ctx, query, args...).Scan(&invoiceID, &accountID, &subscriptionID, &currency, &attemptID, &invoiceAmount, &total, &paid); err == sql.ErrNoRows {
				return ErrBillingNotFound
			} else if err != nil {
				return err
			}
			if strings.ToUpper(currency) != event.currency || event.amount < 1 || event.amount > invoiceAmount || event.amount > total-paid {
				return ErrBillingConflict
			}
			nextPaid := paid + event.amount
			nextState := "PARTIAL"
			if nextPaid == total {
				nextState = "PAID"
			}
			attemptResult, err := tx.ExecContext(ctx, `UPDATE billing_payment_attempts SET state='SUCCEEDED',provider_reference=CASE WHEN ?<>'' THEN ? ELSE provider_reference END,updated_at=? WHERE id=? AND state IN ('PENDING','CREATING')`, event.refundReference, event.refundReference, nowUnix(), attemptID)
			if err != nil {
				return err
			}
			attemptChanged, err := attemptResult.RowsAffected()
			if err != nil {
				return err
			}
			if attemptChanged != 1 {
				return ErrBillingConflict
			}
			invoiceResult, err := tx.ExecContext(ctx, `UPDATE billing_invoices SET paid_minor=?,state=? WHERE id=? AND paid_minor=? AND total_minor-paid_minor-credited_minor>=?`, nextPaid, nextState, invoiceID, paid, event.amount)
			if err != nil {
				return err
			}
			invoiceChanged, err := invoiceResult.RowsAffected()
			if err != nil {
				return err
			}
			if invoiceChanged != 1 {
				return ErrBillingConflict
			}
			if nextState == "PAID" && subscriptionID != "" {
				result, err := tx.ExecContext(ctx, `UPDATE billing_subscriptions SET state='ACTIVE',updated_at=? WHERE id=? AND state IN ('PENDING_ACTIVATION','PAST_DUE')`, nowUnix(), subscriptionID)
				if err != nil {
					return err
				}
				changed, err := result.RowsAffected()
				if err != nil {
					return err
				}
				if changed == 1 {
					eventID, err := billingID()
					if err != nil {
						return err
					}
					idem := "webhook:" + item.provider + ":" + item.eventID
					if _, err := tx.ExecContext(ctx, `INSERT INTO billing_events(id,subscription_id,account_id,event_type,old_state,new_state,payload_json,idempotency_key,created_at) VALUES(?,?,?,?,?,?,?,?,?)`, eventID, subscriptionID, accountID, "payment_activated_subscription", "PENDING_ACTIVATION", "ACTIVE", "{}", idem, nowUnix()); err != nil {
						return err
					}
					if err := s.auditTx(ctx, tx, "system", item.provider, "subscription.activated", "subscription", subscriptionID, item.provider, "success", "", "", idem); err != nil {
						return err
					}
				}
				if err := s.advanceSubscriptionPeriodTx(ctx, tx, subscriptionID, invoiceID, nowUnix()); err != nil {
					return err
				}
			}
			if err := s.auditTx(ctx, tx, "system", item.provider, "payment.provider_recorded", "invoice", invoiceID, item.provider, "success", "", "", "webhook:"+item.eventID); err != nil {
				return err
			}
		} else if event.failed {
			var subscriptionID, invoiceID, attemptID string
			args := []any{item.provider}
			query := `SELECT invoice_id,subscription_id,id FROM billing_payment_attempts WHERE provider_id=? AND state IN ('PENDING','CREATING') AND provider_reference IN (` + billingSQLPlaceholders(len(event.references)) + `) LIMIT 1`
			for _, reference := range event.references {
				args = append(args, reference)
			}
			if len(args) == 1 {
				return ErrBillingNotFound
			}
			if err := tx.QueryRowContext(ctx, query, args...).Scan(&invoiceID, &subscriptionID, &attemptID); err == sql.ErrNoRows {
				return ErrBillingNotFound
			} else if err != nil {
				return err
			}
			attemptResult, err := tx.ExecContext(ctx, `UPDATE billing_payment_attempts SET state='FAILED',error_code='PAYMENT_FAILED',updated_at=? WHERE id=? AND state IN ('PENDING','CREATING')`, nowUnix(), attemptID)
			if err != nil {
				return err
			}
			changed, err := attemptResult.RowsAffected()
			if err != nil {
				return err
			}
			if changed != 1 {
				return ErrBillingConflict
			}
			if _, err := tx.ExecContext(ctx, `UPDATE billing_invoices SET state=CASE WHEN paid_minor>0 THEN 'PARTIAL' WHEN credited_minor>0 THEN 'PARTIALLY_CREDITED' ELSE 'DUE' END WHERE id=? AND state IN ('ISSUED','DUE','OVERDUE','PARTIAL','PARTIALLY_CREDITED')`, invoiceID); err != nil {
				return err
			}
			if subscriptionID != "" {
				if _, err := tx.ExecContext(ctx, `UPDATE billing_subscriptions SET state='PAST_DUE',updated_at=? WHERE id=? AND state='ACTIVE'`, nowUnix(), subscriptionID); err != nil {
					return err
				}
			}
			if err := s.auditTx(ctx, tx, "system", item.provider, "payment.provider_failed", "invoice", invoiceID, item.provider, "failure", "PAYMENT_FAILED", "", "webhook:"+item.eventID); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE billing_webhook_events SET state='PROCESSED',attempts=attempts+1,last_error_code='',processed_at=? WHERE id=? AND state IN ('RECEIVED','RETRY')`, nowUnix(), item.id); err != nil {
			return err
		}
		return nil
	})
}

func billingSQLPlaceholders(count int) string {
	if count < 1 {
		return "NULL"
	}
	return strings.TrimRight(strings.Repeat("?,", count), ",")
}
func stringArgs(values []string) []any {
	args := make([]any, len(values))
	for i, value := range values {
		args[i] = value
	}
	return args
}

func parseBillingPaymentEvent(provider, eventType string, payload []byte) (billingPaymentEvent, error) {
	var root map[string]any
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	if err := decoder.Decode(&root); err != nil {
		return billingPaymentEvent{}, err
	}
	event := billingPaymentEvent{}
	switch provider {
	case "stripe":
		data, _ := root["data"].(map[string]any)
		object, _ := data["object"].(map[string]any)
		metadata, _ := object["metadata"].(map[string]any)
		event.invoiceID = stringValue(metadata["invoice_id"])
		event.references = append(event.references, stringValue(object["id"]))
		event.currency = strings.ToUpper(stringValue(object["currency"]))
		event.amount = intValue(object["amount_total"])
		if event.amount == 0 {
			event.amount = intValue(object["amount_received"])
			if event.amount == 0 {
				event.amount = intValue(object["amount"])
			}
		}
		mode := stringValue(object["mode"])
		event.setupCheckout = eventType == "checkout.session.completed" && mode == "setup"
		event.setupIntentID = stringValue(object["setup_intent"])
		event.customerID = stringValue(object["customer"])
		event.paymentMethodID = stringValue(object["payment_method"])
		setupMetadata, _ := object["metadata"].(map[string]any)
		event.setupID = stringValue(setupMetadata["billing_setup_id"])
		event.setupSucceeded = eventType == "setup_intent.succeeded"
		event.setupFailed = eventType == "setup_intent.setup_failed"
		if event.setupSucceeded || event.setupFailed {
			event.setupIntentID = stringValue(object["id"])
		}
		if paymentIntent := stringValue(object["payment_intent"]); paymentIntent != "" {
			event.references = append(event.references, paymentIntent)
			event.refundReference = paymentIntent
		}
		if eventType == "payment_intent.succeeded" {
			event.refundReference = stringValue(object["id"])
		}
		event.succeeded = (eventType == "checkout.session.completed" && mode != "setup") || eventType == "payment_intent.succeeded"
		event.failed = eventType == "checkout.session.async_payment_failed" || eventType == "payment_intent.payment_failed"
	case "paddle":
		data, _ := root["data"].(map[string]any)
		details, _ := data["details"].(map[string]any)
		totals, _ := details["totals"].(map[string]any)
		custom, _ := data["custom_data"].(map[string]any)
		event.invoiceID = stringValue(custom["invoice_id"])
		event.references = append(event.references, stringValue(data["id"]))
		event.currency = strings.ToUpper(stringValue(totals["currency_code"]))
		event.amount = intValue(totals["total"])
		raw := stringValue(totals["total"])
		if number, ok := totals["total"].(json.Number); ok {
			raw = number.String()
		}
		if raw != "" {
			var err error
			event.amount, err = decimalToMinor(event.currency, raw)
			if err != nil {
				return billingPaymentEvent{}, err
			}
		}
		event.succeeded = eventType == "transaction.completed"
		event.failed = eventType == "transaction.payment_failed" || eventType == "transaction.past_due"
	case "paypal":
		resource, _ := root["resource"].(map[string]any)
		amount, _ := resource["amount"].(map[string]any)
		related, _ := resource["supplementary_data"].(map[string]any)
		relatedIDs, _ := related["related_ids"].(map[string]any)
		event.invoiceID = stringValue(resource["invoice_id"])
		event.references = append(event.references, stringValue(resource["id"]), stringValue(relatedIDs["order_id"]))
		event.currency = strings.ToUpper(stringValue(amount["currency_code"]))
		event.amount = intValue(amount["value"])
		event.refundReference = stringValue(resource["id"])
		if raw := stringValue(amount["value"]); event.amount == 0 && raw != "" {
			var err error
			event.amount, err = decimalToMinor(event.currency, raw)
			if err != nil {
				return billingPaymentEvent{}, err
			}
		}
		event.succeeded = eventType == "PAYMENT.CAPTURE.COMPLETED"
		event.failed = eventType == "PAYMENT.CAPTURE.DENIED" || eventType == "PAYMENT.CAPTURE.DECLINED"
	default:
		return billingPaymentEvent{}, ErrBillingUnsupported
	}
	if event.setupCheckout && (len(event.references) == 0 || event.references[0] == "" || event.setupIntentID == "" || event.customerID == "") {
		return billingPaymentEvent{}, ErrBillingInvalid
	}
	if event.setupSucceeded && (event.customerID == "" || event.paymentMethodID == "" || event.setupID == "") {
		return billingPaymentEvent{}, ErrBillingInvalid
	}
	if event.setupFailed && (event.customerID == "" || event.setupID == "") {
		return billingPaymentEvent{}, ErrBillingInvalid
	}
	filtered := event.references[:0]
	seen := map[string]bool{}
	for _, ref := range event.references {
		if ref != "" && !seen[ref] {
			filtered = append(filtered, ref)
			seen[ref] = true
		}
	}
	event.references = filtered
	if (event.succeeded || event.failed) && len(event.references) == 0 && event.invoiceID == "" {
		return billingPaymentEvent{}, ErrBillingInvalid
	}
	return event, nil
}

func stringValue(value any) string {
	if text, ok := value.(string); ok {
		return text
	}
	return ""
}
func intValue(value any) int64 {
	switch number := value.(type) {
	case json.Number:
		parsed, _ := number.Int64()
		return parsed
	case string:
		parsed, _ := strconv.ParseInt(number, 10, 64)
		return parsed
	}
	return 0
}

func decimalToMinor(currency, value string) (int64, error) {
	exponent := currencyExponent(currency)
	parts := strings.Split(value, ".")
	if len(parts) > 2 {
		return 0, ErrBillingInvalid
	}
	whole, err := strconv.ParseInt(parts[0], 10, 64)
	scale := int64Pow10(exponent)
	if err != nil || whole < 0 || whole > math.MaxInt64/scale {
		return 0, ErrBillingInvalid
	}
	fraction := ""
	if len(parts) == 2 {
		fraction = parts[1]
	}
	if len(fraction) > exponent {
		return 0, ErrBillingInvalid
	}
	fraction += strings.Repeat("0", exponent-len(fraction))
	minor := whole * scale
	if fraction != "" {
		n, e := strconv.ParseInt(fraction, 10, 64)
		if e != nil || minor > math.MaxInt64-n {
			return 0, ErrBillingInvalid
		}
		minor += n
	}
	return minor, nil
}

func currencyExponent(currency string) int {
	switch strings.ToUpper(currency) {
	case "BIF", "CLP", "DJF", "GNF", "JPY", "KMF", "KRW", "PYG", "RWF", "UGX", "VND", "VUV", "XAF", "XOF", "XPF":
		return 0
	case "BHD", "IQD", "JOD", "KWD", "LYD", "OMR", "TND":
		return 3
	default:
		return 2
	}
}
func int64Pow10(exponent int) int64 {
	value := int64(1)
	for i := 0; i < exponent; i++ {
		value *= 10
	}
	return value
}
