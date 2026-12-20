package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
)

type userDataExportBilling struct {
	Account             map[string]any   `json:"account,omitempty"`
	Subscriptions       []map[string]any `json:"subscriptions"`
	Events              []map[string]any `json:"events"`
	PaymentMethods      []map[string]any `json:"payment_methods"`
	PaymentMethodSetups []map[string]any `json:"payment_method_setups"`
	Refunds             []map[string]any `json:"refunds"`
	PaymentAttempts     []map[string]any `json:"payment_attempts"`
	Invoices            []map[string]any `json:"invoices"`
	InvoiceItems        []map[string]any `json:"invoice_items"`
	CreditNotes         []map[string]any `json:"credit_notes"`
	UsageRecords        []map[string]any `json:"usage_records"`
	TaxRecords          []map[string]any `json:"tax_records"`
	NotificationEvents  []map[string]any `json:"notification_events"`
	UsageSnapshots      []map[string]any `json:"usage_snapshots"`
}

const billingAccountForUser = `(SELECT id FROM billing_accounts WHERE owner_type='user' AND owner_id=?)`

func (s *BillingService) exportUserData(ctx context.Context, userID int64) (*userDataExportBilling, error) {
	if s == nil || s.db == nil || userID <= 0 {
		return nil, fmt.Errorf("invalid billing export owner")
	}
	result := &userDataExportBilling{}
	var err error
	result.Account, err = loadBillingExportAccount(ctx, s.db, userID)
	if err != nil {
		return nil, err
	}
	queries := []struct {
		destination *[]map[string]any
		query       string
	}{
		{&result.Subscriptions, `SELECT id,plan_id,state,cycle,currency,period_start,period_end,trial_end,cancel_at_period_end,cancelled_at,pending_plan_id,pending_change_at,created_at,updated_at FROM billing_subscriptions WHERE account_id=` + billingAccountForUser + ` ORDER BY created_at,id`},
		{&result.Events, `SELECT id,subscription_id,event_type,old_state,new_state,payload_json,created_at FROM billing_events WHERE account_id=` + billingAccountForUser + ` ORDER BY created_at,id`},
		{&result.PaymentMethods, `SELECT id,provider_id,method_type,display_label,is_default,created_at FROM billing_payment_methods WHERE account_id=` + billingAccountForUser + ` ORDER BY created_at,id`},
		{&result.PaymentMethodSetups, `SELECT id,provider_id,state,created_at,updated_at FROM billing_payment_method_setups WHERE account_id=` + billingAccountForUser + ` ORDER BY created_at,id`},
		{&result.Refunds, `SELECT r.id,r.invoice_id,r.payment_attempt_id,i.invoice_number,r.provider_id,r.amount_minor,r.currency,r.reason,r.state,r.created_at,r.updated_at FROM billing_refunds r JOIN billing_invoices i ON i.id=r.invoice_id WHERE i.account_id=` + billingAccountForUser + ` ORDER BY r.created_at,r.id`},
		{&result.PaymentAttempts, `SELECT id,subscription_id,invoice_id,provider_id,amount_minor,currency,state,error_code,created_at,updated_at FROM billing_payment_attempts WHERE account_id=` + billingAccountForUser + ` ORDER BY created_at,id`},
		{&result.Invoices, `SELECT id,subscription_id,invoice_number,state,currency,subtotal_minor,tax_minor,total_minor,paid_minor,credited_minor,due_at,issued_at,snapshot_json,needs_tax_review,created_at FROM billing_invoices WHERE account_id=` + billingAccountForUser + ` ORDER BY issued_at,id`},
		{&result.InvoiceItems, `SELECT item.id,item.invoice_id,item.description,item.service_type,item.quantity,item.unit_minor,item.total_minor,item.tax_rate_bps,item.tax_minor FROM billing_invoice_items item JOIN billing_invoices invoice ON invoice.id=item.invoice_id WHERE invoice.account_id=` + billingAccountForUser + ` ORDER BY invoice.issued_at,item.id`},
		{&result.CreditNotes, `SELECT note.id,note.invoice_id,note.credit_number,note.amount_minor,note.currency,note.reason,note.state,note.created_at FROM billing_credit_notes note JOIN billing_invoices invoice ON invoice.id=note.invoice_id WHERE invoice.account_id=` + billingAccountForUser + ` ORDER BY note.created_at,note.id`},
		{&result.UsageRecords, `SELECT id,meter_id,value_micros,period_start,period_end,state,dimensions_json,created_at FROM billing_usage_records WHERE account_id=` + billingAccountForUser + ` ORDER BY period_start,id`},
		{&result.TaxRecords, `SELECT record.id,record.invoice_id,record.country,record.region,record.service_type,record.rate_bps,record.taxable_minor,record.tax_minor,record.tax_id,record.reverse_charge,record.rule_snapshot,record.created_at FROM billing_tax_records record JOIN billing_invoices invoice ON invoice.id=record.invoice_id WHERE invoice.account_id=` + billingAccountForUser + ` ORDER BY record.created_at,record.id`},
		{&result.NotificationEvents, `SELECT id,event_type,reference,state,attempts,created_at,delivered_at FROM billing_notification_events WHERE account_id=` + billingAccountForUser + ` ORDER BY created_at,id`},
		{&result.UsageSnapshots, `SELECT id,meter_id,period_kind,period_start,period_end,value_micros,created_at FROM billing_usage_snapshots WHERE account_id=` + billingAccountForUser + ` ORDER BY period_start,id`},
	}
	for _, item := range queries {
		*item.destination, err = loadBillingExportRows(ctx, s.db, item.query, userID)
		if err != nil {
			return nil, err
		}
	}
	return result, nil
}

func loadBillingExportAccount(ctx context.Context, db interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, userID int64) (map[string]any, error) {
	rows, err := db.QueryContext(ctx, `SELECT id,legal_name,email,address_json,currency,locale,tax_id,tax_id_verified,created_at,updated_at FROM billing_accounts WHERE owner_type='user' AND owner_id=?`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		return nil, rows.Err()
	}
	account, err := scanBillingExportRow(rows)
	if err != nil {
		return nil, err
	}
	if rows.Next() {
		return nil, fmt.Errorf("multiple billing accounts found for one user")
	}
	return account, rows.Err()
}

func loadBillingExportRows(ctx context.Context, db interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, query string, userID int64) ([]map[string]any, error) {
	rows, err := db.QueryContext(ctx, query, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	result := make([]map[string]any, 0)
	for rows.Next() {
		item, err := scanBillingExportRow(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func scanBillingExportRow(rows *sql.Rows) (map[string]any, error) {
	columns, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	values := make([]any, len(columns))
	scanners := make([]any, len(columns))
	for index := range values {
		scanners[index] = &values[index]
	}
	if err := rows.Scan(scanners...); err != nil {
		return nil, err
	}
	result := make(map[string]any, len(columns))
	for index, column := range columns {
		value := values[index]
		if bytes, ok := value.([]byte); ok {
			value = string(bytes)
		}
		if raw, ok := value.(string); ok && strings.HasSuffix(column, "_json") {
			var parsed any
			if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
				return nil, fmt.Errorf("invalid billing JSON column %q", column)
			}
			value = redactBillingExportValue(parsed)
		}
		result[column] = value
	}
	return result, nil
}

func redactBillingExportValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		result := make(map[string]any, len(typed))
		for key, item := range typed {
			normalized := strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(key))
			if strings.Contains(normalized, "token") || strings.Contains(normalized, "hash") || strings.Contains(normalized, "password") || strings.Contains(normalized, "secret") || strings.Contains(normalized, "credential") || strings.Contains(normalized, "privatekey") || strings.Contains(normalized, "idempotencykey") || strings.Contains(normalized, "providerreference") || strings.Contains(normalized, "customerreference") || strings.Contains(normalized, "paymentmethodreference") {
				continue
			}
			result[key] = redactBillingExportValue(item)
		}
		return result
	case []any:
		result := make([]any, len(typed))
		for index, item := range typed {
			result[index] = redactBillingExportValue(item)
		}
		return result
	default:
		return value
	}
}
