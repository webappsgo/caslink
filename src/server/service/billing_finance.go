package service

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/common/httpretry"
	"github.com/webappsgo/caslink/src/server/store"
)

// BillingAccountExport contains the portable records owned by one billing account.
type BillingAccountExport struct {
	ExportedAt      int64                          `json:"exported_at"`
	Account         BillingAccount                 `json:"account"`
	Subscriptions   []BillingSubscription          `json:"subscriptions"`
	Invoices        []BillingInvoice               `json:"invoices"`
	CreditNotes     []BillingCreditNote            `json:"credit_notes"`
	PaymentAttempts []BillingPaymentAttemptSummary `json:"payment_attempts"`
}

// BillingPaymentAttemptSummary omits provider references and idempotency keys.
type BillingPaymentAttemptSummary struct {
	ID             string `json:"id"`
	InvoiceID      string `json:"invoice_id,omitempty"`
	SubscriptionID string `json:"subscription_id,omitempty"`
	ProviderID     string `json:"provider_id"`
	AmountMinor    int64  `json:"amount_minor"`
	Currency       string `json:"currency"`
	State          string `json:"state"`
	ErrorCode      string `json:"error_code,omitempty"`
	CreatedAt      int64  `json:"created_at"`
	UpdatedAt      int64  `json:"updated_at"`
}

// ExportBillingAccount gathers a complete portable billing history for an account.
func (s *BillingService) ExportBillingAccount(ctx context.Context, accountID string) (BillingAccountExport, error) {
	account, err := s.GetAccountByID(ctx, accountID)
	if err != nil {
		return BillingAccountExport{}, err
	}
	export := BillingAccountExport{ExportedAt: time.Now().UTC().Unix(), Account: account}
	export.Subscriptions, err = s.ListAccountSubscriptions(ctx, accountID)
	if err != nil {
		return BillingAccountExport{}, err
	}
	queryCtx, cancelQuery := context.WithTimeout(ctx, 60*time.Second)
	defer cancelQuery()
	rows, err := s.db.QueryContext(queryCtx, `SELECT id FROM billing_invoices WHERE account_id=? ORDER BY issued_at,id`, accountID)
	if err != nil {
		cancelQuery()
		return BillingAccountExport{}, err
	}
	var invoiceIDs []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return BillingAccountExport{}, errors.Join(err, rows.Close())
		}
		invoiceIDs = append(invoiceIDs, id)
	}
	if err := rows.Err(); err != nil {
		return BillingAccountExport{}, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		cancelQuery()
		return BillingAccountExport{}, err
	}
	cancelQuery()
	for _, id := range invoiceIDs {
		invoice, e := s.GetAccountInvoice(ctx, accountID, id)
		if e != nil {
			return BillingAccountExport{}, e
		}
		export.Invoices = append(export.Invoices, invoice)
	}
	export.CreditNotes, err = s.ListCreditNotes(ctx, accountID, 500)
	if err != nil {
		return BillingAccountExport{}, err
	}
	attemptCtx, cancelAttempts := context.WithTimeout(ctx, 60*time.Second)
	defer cancelAttempts()
	attemptRows, err := s.db.QueryContext(attemptCtx, `SELECT id,invoice_id,subscription_id,provider_id,amount_minor,currency,state,error_code,created_at,updated_at FROM billing_payment_attempts WHERE account_id=? ORDER BY created_at,id`, accountID)
	if err != nil {
		return BillingAccountExport{}, err
	}
	defer func() { _ = attemptRows.Close() }()
	for attemptRows.Next() {
		var item BillingPaymentAttemptSummary
		if err := attemptRows.Scan(&item.ID, &item.InvoiceID, &item.SubscriptionID, &item.ProviderID, &item.AmountMinor, &item.Currency, &item.State, &item.ErrorCode, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return BillingAccountExport{}, err
		}
		export.PaymentAttempts = append(export.PaymentAttempts, item)
	}
	if err := attemptRows.Err(); err != nil {
		return BillingAccountExport{}, err
	}
	if err := attemptRows.Close(); err != nil {
		return BillingAccountExport{}, fmt.Errorf("close billing payment-attempt rows: %w", err)
	}
	return export, nil
}

type BillingReport struct {
	GeneratedAt                        int64            `json:"generated_at"`
	ActiveSubscriptions                int64            `json:"active_subscriptions"`
	SubscriptionsByState               map[string]int64 `json:"subscriptions_by_state"`
	MRRByCurrency                      map[string]int64 `json:"mrr_by_currency_minor"`
	ARRByCurrency                      map[string]int64 `json:"arr_by_currency_minor"`
	OpenReceivablesByCurrency          map[string]int64 `json:"open_receivables_by_currency_minor"`
	TaxAssessedByJurisdiction          map[string]int64 `json:"tax_assessed_by_jurisdiction_minor"`
	PaymentAttemptsByState             map[string]int64 `json:"payment_attempts_by_state"`
	InvoicesNeedingTaxReview           int64            `json:"invoices_needing_tax_review"`
	CancelledSubscriptions30d          int64            `json:"cancelled_subscriptions_30d"`
	ARPUByCurrency                     map[string]int64 `json:"arpu_by_currency_minor"`
	LTVByCurrency                      map[string]int64 `json:"ltv_by_currency_minor"`
	ProviderHealthByState              map[string]int64 `json:"provider_health_by_state"`
	InvoiceReconciliationDiscrepancies int64            `json:"invoice_reconciliation_discrepancies"`
}

// BillingReportSnapshot returns deterministic operational and revenue aggregates.
func (s *BillingService) BillingReportSnapshot(ctx context.Context) (BillingReport, error) {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 2*time.Minute)
	defer cancelQuery()
	ctx = queryCtx
	report := BillingReport{GeneratedAt: time.Now().UTC().Unix(), SubscriptionsByState: map[string]int64{}, MRRByCurrency: map[string]int64{}, ARRByCurrency: map[string]int64{}, OpenReceivablesByCurrency: map[string]int64{}, TaxAssessedByJurisdiction: map[string]int64{}, PaymentAttemptsByState: map[string]int64{}, ARPUByCurrency: map[string]int64{}, LTVByCurrency: map[string]int64{}, ProviderHealthByState: map[string]int64{}}
	rows, err := s.db.QueryContext(ctx, `SELECT state,cycle,currency,COUNT(*) FROM billing_subscriptions GROUP BY state,cycle,currency`)
	if err != nil {
		return report, err
	}
	type subscriptionGroup struct {
		state, cycle, currency string
		count                  int64
	}
	var groups []subscriptionGroup
	for rows.Next() {
		var group subscriptionGroup
		if err := rows.Scan(&group.state, &group.cycle, &group.currency, &group.count); err != nil {
			return report, errors.Join(err, rows.Close())
		}
		groups = append(groups, group)
	}
	if err := rows.Err(); err != nil {
		return report, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return report, err
	}
	for _, group := range groups {
		report.SubscriptionsByState[group.state] += group.count
		if group.state == "ACTIVE" {
			report.ActiveSubscriptions += group.count
			var price int64
			column := "monthly_minor"
			if group.cycle == "yearly" {
				column = "yearly_minor"
			}
			err := s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(p.`+column+`),0) FROM billing_subscriptions b JOIN billing_plans p ON p.id=b.plan_id WHERE b.state='ACTIVE' AND b.cycle=? AND b.currency=?`, group.cycle, group.currency).Scan(&price)
			if err != nil {
				return report, err
			}
			if group.cycle == "yearly" {
				report.MRRByCurrency[group.currency] += price / 12
			} else {
				report.MRRByCurrency[group.currency] += price
			}
		}
	}
	for currency, mrr := range report.MRRByCurrency {
		report.ARRByCurrency[currency] = mrr * 12
	}
	for currency, mrr := range report.MRRByCurrency {
		var active, cancelled int64
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM billing_subscriptions WHERE state='ACTIVE' AND currency=?`, currency).Scan(&active); err != nil {
			return report, err
		}
		if active > 0 {
			report.ARPUByCurrency[currency] = mrr / active
		}
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM billing_subscriptions WHERE state='CANCELLED' AND currency=? AND cancelled_at>=?`, currency, report.GeneratedAt-30*86400).Scan(&cancelled); err != nil {
			return report, err
		}
		cohort := active + cancelled
		if cohort > 0 && cancelled > 0 {
			monthlyChurn := float64(cancelled) / float64(cohort)
			report.LTVByCurrency[currency] = int64(float64(report.ARPUByCurrency[currency]) / monthlyChurn)
		}
	}
	queries := []struct {
		query string
		dest  map[string]int64
	}{{`SELECT currency,COALESCE(SUM(total_minor-paid_minor-credited_minor),0) FROM billing_invoices WHERE state NOT IN ('PAID','VOID','CREDITED') GROUP BY currency`, report.OpenReceivablesByCurrency}, {`SELECT state,COUNT(*) FROM billing_payment_attempts GROUP BY state`, report.PaymentAttemptsByState}}
	for _, item := range queries {
		rows, err := s.db.QueryContext(ctx, item.query)
		if err != nil {
			return report, err
		}
		for rows.Next() {
			var key string
			var value int64
			if err := rows.Scan(&key, &value); err != nil {
				return report, errors.Join(err, rows.Close())
			}
			item.dest[key] = value
		}
		if err := rows.Err(); err != nil {
			return report, errors.Join(err, rows.Close())
		}
		if err := rows.Close(); err != nil {
			return report, err
		}
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM billing_invoices WHERE needs_tax_review=1`).Scan(&report.InvoicesNeedingTaxReview); err != nil {
		return report, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM billing_subscriptions WHERE state='CANCELLED' AND cancelled_at>=?`, report.GeneratedAt-30*86400).Scan(&report.CancelledSubscriptions30d); err != nil {
		return report, err
	}
	rows, err = s.db.QueryContext(ctx, `SELECT state,COUNT(*) FROM billing_providers GROUP BY state`)
	if err != nil {
		return report, err
	}
	for rows.Next() {
		var state string
		var count int64
		if err := rows.Scan(&state, &count); err != nil {
			return report, errors.Join(err, rows.Close())
		}
		report.ProviderHealthByState[state] = count
	}
	if err := rows.Err(); err != nil {
		return report, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return report, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM billing_invoices WHERE total_minor<>subtotal_minor+tax_minor OR paid_minor<0 OR credited_minor<0 OR credited_minor>total_minor`).Scan(&report.InvoiceReconciliationDiscrepancies); err != nil {
		return report, err
	}
	rows, err = s.db.QueryContext(ctx, `SELECT country,region,COALESCE(SUM(tax_minor),0) FROM billing_tax_records GROUP BY country,region`)
	if err != nil {
		return report, err
	}
	for rows.Next() {
		var country, region string
		var amount int64
		if err := rows.Scan(&country, &region, &amount); err != nil {
			return report, errors.Join(err, rows.Close())
		}
		report.TaxAssessedByJurisdiction[country+"/"+region] = amount
	}
	if err := rows.Err(); err != nil {
		return report, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return report, err
	}
	return report, nil
}

// ListUnknownPaymentAttempts returns non-sensitive attempts requiring review.
func (s *BillingService) ListUnknownPaymentAttempts(ctx context.Context, limit int) ([]BillingPaymentAttemptSummary, error) {
	if limit < 1 || limit > 500 {
		limit = 100
	}
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	rows, err := s.db.QueryContext(queryCtx, `SELECT id,invoice_id,subscription_id,provider_id,amount_minor,currency,state,error_code,created_at,updated_at FROM billing_payment_attempts WHERE state='UNKNOWN' ORDER BY updated_at,id LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	items := make([]BillingPaymentAttemptSummary, 0)
	for rows.Next() {
		var item BillingPaymentAttemptSummary
		if err := rows.Scan(&item.ID, &item.InvoiceID, &item.SubscriptionID, &item.ProviderID, &item.AmountMinor, &item.Currency, &item.State, &item.ErrorCode, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return items, nil
}

// ResolveUnknownPaymentAttempt records an evidence-backed administrator decision.
func (s *BillingService) ResolveUnknownPaymentAttempt(ctx context.Context, id, decision, evidence, actorType, actorID, ip string) error {
	id, decision, evidence = strings.TrimSpace(id), strings.ToUpper(strings.TrimSpace(decision)), strings.TrimSpace(evidence)
	if id == "" || (decision != "SUCCEEDED" && decision != "FAILED") || evidence == "" || len(evidence) > 500 {
		return ErrBillingInvalid
	}
	return s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		var err error
		var accountID, invoiceID, subscriptionID, currency string
		var amount, total, paid, credited int64
		err = tx.QueryRowContext(ctx, `SELECT p.account_id,p.invoice_id,p.subscription_id,p.currency,p.amount_minor,i.total_minor,i.paid_minor,i.credited_minor FROM billing_payment_attempts p JOIN billing_invoices i ON i.id=p.invoice_id WHERE p.id=? AND p.state='UNKNOWN'`, id).Scan(&accountID, &invoiceID, &subscriptionID, &currency, &amount, &total, &paid, &credited)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrBillingNotFound
		}
		if err != nil {
			return err
		}
		now := nowUnix()
		if decision == "SUCCEEDED" {
			if amount < 1 || amount > total-paid-credited {
				return ErrBillingConflict
			}
			nextPaid := paid + amount
			nextState := "PARTIAL"
			if nextPaid+credited >= total {
				nextState = "PAID"
			}
			if _, err = tx.ExecContext(ctx, `UPDATE billing_invoices SET paid_minor=?,state=? WHERE id=? AND paid_minor=?`, nextPaid, nextState, invoiceID, paid); err != nil {
				return err
			}
			if nextState == "PAID" && subscriptionID != "" {
				if _, err = tx.ExecContext(ctx, `UPDATE billing_subscriptions SET state='ACTIVE',updated_at=? WHERE id=? AND state IN ('PENDING_ACTIVATION','PAST_DUE')`, now, subscriptionID); err != nil {
					return err
				}
				if err := s.advanceSubscriptionPeriodTx(ctx, tx, subscriptionID, invoiceID, now); err != nil {
					return err
				}
			}
		}
		if _, err = tx.ExecContext(ctx, `UPDATE billing_payment_attempts SET state=?,error_code=?,updated_at=? WHERE id=? AND state='UNKNOWN'`, decision, "ADMIN_RESOLVED", now, id); err != nil {
			return err
		}
		if err := s.auditTx(ctx, tx, actorType, actorID, "payment_attempt.resolved", "payment_attempt", id, "", "success", "", ip, evidence); err != nil {
			return err
		}
		return nil
	})
}

type BillingCreditNote struct {
	ID          string `json:"id"`
	InvoiceID   string `json:"invoice_id"`
	AccountID   string `json:"account_id"`
	Number      string `json:"credit_number"`
	AmountMinor int64  `json:"amount_minor"`
	Currency    string `json:"currency"`
	Reason      string `json:"reason"`
	State       string `json:"state"`
	CreatedBy   string `json:"created_by"`
	CreatedAt   int64  `json:"created_at"`
}

// RefundInvoice requests a provider refund against a webhook-verified capture
// reference, then issues the matching immutable credit note idempotently.
func (s *BillingService) RefundInvoice(ctx context.Context, invoiceID string, amount int64, reason, actorType, actorID, ip, idem string) (BillingCreditNote, error) {
	invoiceID, reason, idem = strings.TrimSpace(invoiceID), strings.TrimSpace(reason), strings.TrimSpace(idem)
	if invoiceID == "" || amount < 1 || reason == "" || len(reason) > 500 || idem == "" {
		return BillingCreditNote{}, ErrBillingInvalid
	}
	var refundID, attemptID, providerID, providerRef, currency, state string
	var refundAmount int64
	var priorInvoice, priorReason string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.db.QueryRowContext(queryCtx, `SELECT id,invoice_id,payment_attempt_id,provider_id,provider_reference,amount_minor,currency,reason,state FROM billing_refunds WHERE idempotency_key=?`, idem).Scan(&refundID, &priorInvoice, &attemptID, &providerID, &providerRef, &refundAmount, &currency, &priorReason, &state)
	cancelQuery()
	if err == nil {
		if priorInvoice != invoiceID || refundAmount != amount || priorReason != reason || state == "UNKNOWN" || state == "FAILED" {
			return BillingCreditNote{}, ErrBillingConflict
		}
		if state == "SUCCEEDED" {
			return s.getCreditNoteByIdempotency(ctx, "refund-credit:"+idem)
		}
	} else if err != sql.ErrNoRows {
		return BillingCreditNote{}, err
	} else {
		txErr := s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
			var paid, credited int64
			var accountID string
			if err = tx.QueryRowContext(ctx, `SELECT account_id,currency,paid_minor,credited_minor FROM billing_invoices WHERE id=?`, invoiceID).Scan(&accountID, &currency, &paid, &credited); errors.Is(err, sql.ErrNoRows) {
				return ErrBillingNotFound
			} else if err != nil {
				return err
			}
			if amount > paid-credited {
				return ErrBillingConflict
			}
			var attemptAmount int64
			if err = tx.QueryRowContext(ctx, `SELECT p.id,p.provider_id,p.provider_reference,p.currency,p.amount_minor FROM billing_payment_attempts p WHERE p.invoice_id=? AND p.state='SUCCEEDED' AND p.provider_reference<>'' AND p.provider_id IN ('stripe','paypal') ORDER BY p.updated_at DESC LIMIT 1`, invoiceID).Scan(&attemptID, &providerID, &providerRef, &currency, &attemptAmount); err == sql.ErrNoRows {
				return ErrBillingUnsupported
			} else if err != nil {
				return err
			}
			adapter := s.providers[providerID]
			if adapter == nil || !adapter.Capabilities().Refund || amount > attemptAmount {
				return ErrBillingUnsupported
			}
			var alreadyRefunded int64
			if err = tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(amount_minor),0) FROM billing_refunds WHERE payment_attempt_id=? AND state IN ('CREATING','UNKNOWN','SUCCEEDED')`, attemptID).Scan(&alreadyRefunded); err != nil {
				return err
			}
			if amount > attemptAmount-alreadyRefunded {
				return ErrBillingConflict
			}
			refundID, err = billingID()
			if err != nil {
				return err
			}
			now := nowUnix()
			if _, err = tx.ExecContext(ctx, `INSERT INTO billing_refunds(id,invoice_id,payment_attempt_id,provider_id,provider_reference,amount_minor,currency,reason,state,idempotency_key,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?, 'CREATING',?,?,?)`, refundID, invoiceID, attemptID, providerID, providerRef, amount, currency, reason, idem, now, now); err != nil {
				return err
			}
			return nil
		})
		if txErr != nil {
			return BillingCreditNote{}, txErr
		}
	}
	adapter := s.providers[providerID]
	if adapter == nil || !adapter.Capabilities().Refund {
		return BillingCreditNote{}, ErrBillingUnsupported
	}
	var testMode bool
	queryCtx, cancelQuery = context.WithTimeout(ctx, 5*time.Second)
	if err = s.db.QueryRowContext(queryCtx, `SELECT test_mode FROM billing_providers WHERE id=?`, providerID).Scan(&testMode); err != nil {
		cancelQuery()
		return BillingCreditNote{}, err
	}
	cancelQuery()
	credentials, err := s.ProviderCredentials(ctx, providerID)
	if err != nil {
		return BillingCreditNote{}, err
	}
	err = adapter.Refund(ctx, BillingRefundRequest{PaymentAttemptID: attemptID, ProviderReference: providerRef, AmountMinor: amount, Currency: currency, IdempotencyKey: providerIdempotencyKey(providerID, idem)}, credentials, testMode)
	if err != nil {
		_, _ = s.writeExecContext(ctx, `UPDATE billing_refunds SET state='UNKNOWN',updated_at=? WHERE id=? AND state='CREATING'`, nowUnix(), refundID)
		return BillingCreditNote{}, err
	}
	note, err := s.CreateCreditNote(ctx, invoiceID, amount, reason, actorType, actorID, ip, "refund-credit:"+idem)
	if err != nil {
		return BillingCreditNote{}, err
	}
	if _, err = s.writeExecContext(ctx, `UPDATE billing_refunds SET state='SUCCEEDED',updated_at=? WHERE id=? AND state='CREATING'`, nowUnix(), refundID); err != nil {
		return BillingCreditNote{}, err
	}
	return note, nil
}

func (s *BillingService) getCreditNoteByIdempotency(ctx context.Context, idem string) (BillingCreditNote, error) {
	var note BillingCreditNote
	queryCtx, cancelQuery := context.WithTimeout(ctx, 15*time.Second)
	defer cancelQuery()
	err := s.db.QueryRowContext(queryCtx, `SELECT c.id,c.invoice_id,i.account_id,c.credit_number,c.amount_minor,c.currency,c.reason,c.state,c.created_by,c.created_at FROM billing_credit_notes c JOIN billing_invoices i ON i.id=c.invoice_id WHERE c.idempotency_key=?`, idem).Scan(&note.ID, &note.InvoiceID, &note.AccountID, &note.Number, &note.AmountMinor, &note.Currency, &note.Reason, &note.State, &note.CreatedBy, &note.CreatedAt)
	return note, err
}

var einFormat = regexp.MustCompile(`^[0-9]{2}-?[0-9]{7}$`)

// VerifyAccountTaxID uses the authoritative jurisdiction method available in
// the billing contract. Unsupported credentialed registries remain unverified.
func (s *BillingService) VerifyAccountTaxID(ctx context.Context, accountID, actorType, actorID, ip string) error {
	var addressJSON, taxID string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.db.QueryRowContext(queryCtx, `SELECT address_json,tax_id FROM billing_accounts WHERE id=?`, strings.TrimSpace(accountID)).Scan(&addressJSON, &taxID)
	cancelQuery()
	if errors.Is(err, sql.ErrNoRows) {
		return ErrBillingNotFound
	}
	if err != nil {
		return err
	}
	originalTaxID := taxID
	var address BillingAddress
	if err = decodeBillingAddress(addressJSON, &address); err != nil {
		return ErrBillingInvalid
	}
	country := strings.ToUpper(address.Country)
	taxID = strings.ToUpper(strings.TrimSpace(taxID))
	if taxID == "" || country == "" {
		return ErrBillingInvalid
	}
	failCheck := func(code string) {
		_ = s.audit(ctx, actorType, actorID, "tax_id.verification_failed", "billing_account", accountID, "", "failure", code, ip, "")
	}
	verified, provider, reference := false, "", ""
	switch country {
	case "US":
		provider = "us_ein_format"
		verified = einFormat.MatchString(taxID)
		reference = "format-check:US:EIN"
	case "AT", "BE", "BG", "CY", "CZ", "DE", "DK", "EE", "EL", "ES", "FI", "FR", "HR", "HU", "IE", "IT", "LT", "LU", "LV", "MT", "NL", "PL", "PT", "RO", "SE", "SI", "SK", "XI":
		provider = "eu_vies"
		prefix := country
		number := strings.ReplaceAll(strings.ReplaceAll(taxID, " ", ""), "-", "")
		number = strings.TrimPrefix(number, prefix)
		verified, err = verifyVIES(ctx, prefix, number)
		if err != nil {
			failCheck("REGISTRY_UNAVAILABLE")
			return err
		}
		reference = "vies-check:" + time.Now().UTC().Format(time.RFC3339)
	case "GB":
		provider = "hmrc"
		credentials, credErr := s.TaxProviderCredentials(ctx, provider, actorType, actorID, ip)
		if credErr != nil {
			failCheck("CREDENTIALS_UNAVAILABLE")
			return credErr
		}
		reference, err = verifyHMRCVAT(ctx, taxID, credentials)
		if err != nil {
			failCheck("REGISTRY_UNAVAILABLE")
			return err
		}
		verified = true
	case "AU":
		provider = "abr"
		credentials, credErr := s.TaxProviderCredentials(ctx, provider, actorType, actorID, ip)
		if credErr != nil {
			failCheck("CREDENTIALS_UNAVAILABLE")
			return credErr
		}
		verified, err = verifyABN(ctx, taxID, credentials["authentication_guid"])
		if err != nil {
			failCheck("REGISTRY_UNAVAILABLE")
			return err
		}
		reference = "abr-check:" + time.Now().UTC().Format(time.RFC3339)
	case "IN":
		return ErrBillingUnsupported
	default:
		return ErrBillingUnsupported
	}
	if !verified {
		failCheck("TAX_ID_INVALID")
		return ErrBillingInvalid
	}
	return s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE billing_accounts SET tax_id_verified=1,updated_at=? WHERE id=? AND tax_id=?`, nowUnix(), accountID, originalTaxID)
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
		return s.auditTx(ctx, tx, actorType, actorID, "tax_id.verified", "billing_account", accountID, provider, "success", "", ip, reference)
	})
}

func decodeBillingAddress(raw string, address *BillingAddress) error {
	return json.Unmarshal([]byte(raw), address)
}

func verifyVIES(ctx context.Context, country, number string) (bool, error) {
	requestBody := `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:urn="urn:ec.europa.eu:taxud:vies:services:checkVat:types"><soap:Body><urn:checkVat><urn:countryCode>` + xmlEscape(country) + `</urn:countryCode><urn:vatNumber>` + xmlEscape(number) + `</urn:vatNumber></urn:checkVat></soap:Body></soap:Envelope>`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://ec.europa.eu/taxation_customs/vies/services/checkVatService", strings.NewReader(requestBody))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	req.Header.Set("SOAPAction", "checkVat")
	client := http.Client{Timeout: 5 * time.Second}
	resp, err := httpretry.DoRequest(&client, req, 3, time.Second)
	if err != nil {
		return false, ErrBillingProvider
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return false, ErrBillingProvider
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, ErrBillingProvider
	}
	var result struct {
		Valid bool   `xml:"Body>checkVatResponse>valid"`
		Fault string `xml:"Body>Fault>faultstring"`
	}
	if err := xml.Unmarshal(body, &result); err != nil {
		return false, ErrBillingProvider
	}
	if result.Fault != "" {
		return false, ErrBillingProvider
	}
	return result.Valid, nil
}

func verifyHMRCVAT(ctx context.Context, number string, credentials map[string]string) (string, error) {
	clientID, secret := strings.TrimSpace(credentials["client_id"]), credentials["client_secret"]
	if clientID == "" || secret == "" {
		return "", ErrBillingInvalid
	}
	base := "https://api.service.hmrc.gov.uk"
	if credentials["environment"] == "sandbox" {
		base = "https://test-api.service.hmrc.gov.uk"
	}
	tokenForm := url.Values{"grant_type": {"client_credentials"}, "scope": {"read:vat"}}
	tokenReq, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/oauth/token", strings.NewReader(tokenForm.Encode()))
	if err != nil {
		return "", ErrBillingProvider
	}
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenReq.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(clientID+":"+secret)))
	client := http.Client{Timeout: 5 * time.Second}
	tokenResp, err := httpretry.DoRequest(&client, tokenReq, 3, time.Second)
	if err != nil {
		return "", ErrBillingProvider
	}
	defer func() { _ = tokenResp.Body.Close() }()
	if tokenResp.StatusCode < 200 || tokenResp.StatusCode >= 300 {
		return "", ErrBillingProvider
	}
	var token struct {
		AccessToken string `json:"access_token"`
	}
	if err = json.NewDecoder(io.LimitReader(tokenResp.Body, 32<<10)).Decode(&token); err != nil || token.AccessToken == "" {
		return "", ErrBillingProvider
	}
	cleanNumber := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, number)
	requestURL := base + "/organisations/vat/check-vat-number/lookup/" + url.PathEscape(cleanNumber)
	var responseBody []byte
	err = httpretry.DoWithResponse(ctx, &client, 3, time.Second, func(requestCtx context.Context) (*http.Request, error) {
		request, err := http.NewRequestWithContext(requestCtx, http.MethodGet, requestURL, nil)
		if err != nil {
			return nil, err
		}
		request.Header.Set("Accept", "application/vnd.hmrc.2.0+json")
		request.Header.Set("Authorization", "Bearer "+token.AccessToken)
		return request, nil
	}, func(response *http.Response) error {
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			return httpretry.StatusError(response)
		}
		var readErr error
		responseBody, readErr = io.ReadAll(io.LimitReader(response.Body, (64<<10)+1))
		if readErr == nil && len(responseBody) > 64<<10 {
			return errors.New("HMRC response exceeds size limit")
		}
		return readErr
	})
	if err != nil {
		var statusError *httpretry.HTTPStatusError
		if errors.As(err, &statusError) && statusError.Status == http.StatusNotFound {
			return "", ErrBillingInvalid
		}
		return "", ErrBillingProvider
	}
	var result struct {
		ConsultationNumber string `json:"consultationNumber"`
		Target             struct {
			VATNumber string `json:"vatNumber"`
		} `json:"target"`
	}
	if err = json.Unmarshal(responseBody, &result); err != nil || result.Target.VATNumber == "" {
		return "", ErrBillingProvider
	}
	if strings.TrimLeft(result.Target.VATNumber, "0") != strings.TrimLeft(cleanNumber, "0") {
		return "", ErrBillingConflict
	}
	if result.ConsultationNumber == "" {
		return "", ErrBillingProvider
	}
	return "hmrc-consultation:" + result.ConsultationNumber, nil
}

func verifyABN(ctx context.Context, number, guid string) (bool, error) {
	clean := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, number)
	if len(clean) != 11 || !validABNChecksum(clean) {
		return false, ErrBillingInvalid
	}
	if strings.TrimSpace(guid) == "" {
		return false, ErrBillingInvalid
	}
	query := url.Values{"searchString": {clean}, "includeHistoricalDetails": {"N"}, "authenticationGuid": {guid}}
	requestURL := "https://abr.business.gov.au/ABRXMLSearch/AbrXmlSearch.asmx/SearchByABNv202001?" + query.Encode()
	client := http.Client{Timeout: 5 * time.Second}
	var responseBody []byte
	err := httpretry.DoWithResponse(ctx, &client, 3, time.Second, func(requestCtx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(requestCtx, http.MethodGet, requestURL, nil)
	}, func(response *http.Response) error {
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			return httpretry.StatusError(response)
		}
		var readErr error
		responseBody, readErr = io.ReadAll(io.LimitReader(response.Body, (64<<10)+1))
		if readErr == nil && len(responseBody) > 64<<10 {
			return errors.New("ABN response exceeds size limit")
		}
		return readErr
	})
	if err != nil {
		return false, ErrBillingProvider
	}
	var result struct {
		Response struct {
			Entity []struct {
				ABN struct {
					IdentifierValue string `xml:"identifierValue"`
					Current         string `xml:"isCurrentIndicator"`
				} `xml:"ABN"`
				Status struct {
					Code string `xml:"entityStatusCode"`
				} `xml:"entityStatus"`
			} `xml:"businessEntity"`
		} `xml:"response"`
	}
	if err = xml.Unmarshal(responseBody, &result); err != nil {
		return false, ErrBillingProvider
	}
	for _, entity := range result.Response.Entity {
		if entity.ABN.IdentifierValue == clean && strings.EqualFold(entity.ABN.Current, "Y") && strings.EqualFold(entity.Status.Code, "ACT") {
			return true, nil
		}
	}
	return false, nil
}

func validABNChecksum(value string) bool {
	weights := []int{10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19}
	sum := 0
	for i, r := range value {
		digit := int(r - '0')
		if i == 0 {
			digit--
		}
		sum += digit * weights[i]
	}
	return sum%89 == 0
}

func xmlEscape(value string) string {
	var out strings.Builder
	_ = xml.EscapeText(&out, []byte(value))
	return out.String()
}

func (s *BillingService) CreateCreditNote(ctx context.Context, invoiceID string, amount int64, reason, actorType, actorID, ip, idem string) (BillingCreditNote, error) {
	invoiceID, reason, idem = strings.TrimSpace(invoiceID), strings.TrimSpace(reason), strings.TrimSpace(idem)
	if invoiceID == "" || amount < 1 || reason == "" || len(reason) > 500 || idem == "" {
		return BillingCreditNote{}, ErrBillingInvalid
	}
	var output BillingCreditNote
	var err error
	err = s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		var prior BillingCreditNote
		err = tx.QueryRowContext(ctx, `SELECT c.id,c.invoice_id,i.account_id,c.credit_number,c.amount_minor,c.currency,c.reason,c.state,c.created_by,c.created_at FROM billing_credit_notes c JOIN billing_invoices i ON i.id=c.invoice_id WHERE c.idempotency_key=?`, idem).Scan(&prior.ID, &prior.InvoiceID, &prior.AccountID, &prior.Number, &prior.AmountMinor, &prior.Currency, &prior.Reason, &prior.State, &prior.CreatedBy, &prior.CreatedAt)
		if err == nil {
			if prior.InvoiceID != invoiceID || prior.AmountMinor != amount || prior.Reason != reason {
				return ErrBillingConflict
			}
			output = prior
			return nil
		}
		if err != sql.ErrNoRows {
			return err
		}
		var accountID, currency, state string
		var total, paid, credited int64
		err = tx.QueryRowContext(ctx, `SELECT account_id,currency,state,total_minor,paid_minor,credited_minor FROM billing_invoices WHERE id=?`, invoiceID).Scan(&accountID, &currency, &state, &total, &paid, &credited)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrBillingNotFound
		}
		if err != nil {
			return err
		}
		if state == "CREDITED" || state == "VOID" || amount > total-credited {
			return ErrBillingConflict
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO billing_sequences(prefix,next_number) VALUES('CRN-',0) ON CONFLICT(prefix) DO NOTHING`); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE billing_sequences SET next_number=next_number+1 WHERE prefix='CRN-'`); err != nil {
			return err
		}
		var number int64
		if err = tx.QueryRowContext(ctx, `SELECT next_number FROM billing_sequences WHERE prefix='CRN-'`).Scan(&number); err != nil {
			return err
		}
		id, err := billingID()
		if err != nil {
			return err
		}
		now := nowUnix()
		note := BillingCreditNote{ID: id, InvoiceID: invoiceID, AccountID: accountID, Number: fmt.Sprintf("CRN-%06d", number), AmountMinor: amount, Currency: currency, Reason: reason, State: "ISSUED", CreatedBy: actorType + ":" + actorID, CreatedAt: now}
		if _, err = tx.ExecContext(ctx, `INSERT INTO billing_credit_notes(id,invoice_id,credit_number,amount_minor,currency,reason,state,created_by,idempotency_key,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)`, note.ID, note.InvoiceID, note.Number, note.AmountMinor, note.Currency, note.Reason, note.State, note.CreatedBy, idem, now); err != nil {
			return err
		}
		nextCredited := credited + amount
		nextState := "PARTIALLY_CREDITED"
		if nextCredited >= total {
			nextState = "CREDITED"
		}
		if _, err = tx.ExecContext(ctx, `UPDATE billing_invoices SET credited_minor=?,state=? WHERE id=? AND credited_minor=?`, nextCredited, nextState, invoiceID, credited); err != nil {
			return err
		}
		if err := s.auditTx(ctx, tx, actorType, actorID, "credit_note.issued", "credit_note", note.ID, "", "success", "", ip, idem); err != nil {
			return err
		}
		output = note
		return nil
	})
	return output, err
}

func (s *BillingService) ListCreditNotes(ctx context.Context, accountID string, limit int) ([]BillingCreditNote, error) {
	if limit < 1 || limit > 500 {
		limit = 100
	}
	query := `SELECT c.id,c.invoice_id,i.account_id,c.credit_number,c.amount_minor,c.currency,c.reason,c.state,c.created_by,c.created_at FROM billing_credit_notes c JOIN billing_invoices i ON i.id=c.invoice_id`
	args := []any{}
	if accountID != "" {
		query += ` WHERE i.account_id=?`
		args = append(args, accountID)
	}
	query += ` ORDER BY c.created_at DESC,c.id LIMIT ?`
	args = append(args, limit)
	queryCtx, cancelQuery := context.WithTimeout(ctx, 15*time.Second)
	defer cancelQuery()
	rows, err := s.db.QueryContext(queryCtx, query, args...)
	if err != nil {
		return nil, err
	}
	items := make([]BillingCreditNote, 0)
	for rows.Next() {
		var item BillingCreditNote
		if err := rows.Scan(&item.ID, &item.InvoiceID, &item.AccountID, &item.Number, &item.AmountMinor, &item.Currency, &item.Reason, &item.State, &item.CreatedBy, &item.CreatedAt); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return items, nil
}
