package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/store"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
)

// RenderBillingInvoicePDF produces a compact text PDF from an immutable invoice snapshot.
func RenderBillingInvoicePDF(invoice BillingInvoice) ([]byte, error) {
	lines := []string{"Caslink Invoice", "Invoice: " + invoice.Number, "State: " + invoice.State, "Currency: " + invoice.Currency,
		fmt.Sprintf("Subtotal (minor units): %d", invoice.SubtotalMinor), fmt.Sprintf("Tax (minor units): %d", invoice.TaxMinor),
		fmt.Sprintf("Total (minor units): %d", invoice.TotalMinor), fmt.Sprintf("Paid (minor units): %d", invoice.PaidMinor), "", "Items"}
	for _, item := range invoice.Items {
		lines = append(lines, wrapAuditLine(fmt.Sprintf("%s | quantity %d | unit %d | tax %d bps", item.Description, item.Quantity, item.UnitMinor, item.TaxRateBPS), 92)...)
	}
	const perPage = 48
	pageCount := (len(lines) + perPage - 1) / perPage
	if pageCount == 0 {
		pageCount = 1
	}
	fontID := 3 + 2*pageCount
	objects := make([][]byte, fontID+1)
	pageIDs := make([]string, 0, pageCount)
	for page := 0; page < pageCount; page++ {
		pageID, contentID := 3+2*page, 4+2*page
		pageIDs = append(pageIDs, fmt.Sprintf("%d 0 R", pageID))
		start, end := page*perPage, (page+1)*perPage
		if end > len(lines) {
			end = len(lines)
		}
		var stream strings.Builder
		stream.WriteString("BT /F1 9 Tf 45 750 Td 12 TL\n")
		for _, line := range lines[start:end] {
			stream.WriteString("/Span << /ActualText <" + pdfActualText(line) + "> >> BDC (" + pdfDisplayText(line) + ") Tj EMC T*\n")
		}
		stream.WriteString("ET\n")
		content := stream.String()
		objects[pageID] = []byte(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 %d 0 R >> >> /Contents %d 0 R >>", fontID, contentID))
		objects[contentID] = []byte(fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", len(content), content))
	}
	objects[1] = []byte("<< /Type /Catalog /Pages 2 0 R >>")
	objects[2] = []byte(fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(pageIDs, " "), pageCount))
	objects[fontID] = []byte("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	var pdf bytes.Buffer
	pdf.WriteString("%PDF-1.7\n%âãÏÓ\n")
	offsets := make([]int, len(objects))
	for id := 1; id < len(objects); id++ {
		offsets[id] = pdf.Len()
		fmt.Fprintf(&pdf, "%d 0 obj\n%s\nendobj\n", id, objects[id])
	}
	xrefOffset := pdf.Len()
	fmt.Fprintf(&pdf, "xref\n0 %d\n0000000000 65535 f \n", len(objects))
	for id := 1; id < len(objects); id++ {
		fmt.Fprintf(&pdf, "%010d 00000 n \n", offsets[id])
	}
	fmt.Fprintf(&pdf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objects), xrefOffset)
	return pdf.Bytes(), nil
}

// BillingInvoiceSummary is the customer-safe invoice listing view.
type BillingInvoiceSummary struct {
	ID             string `json:"id"`
	AccountID      string `json:"account_id"`
	SubscriptionID string `json:"subscription_id,omitempty"`
	Number         string `json:"invoice_number"`
	State          string `json:"state"`
	Currency       string `json:"currency"`
	SubtotalMinor  int64  `json:"subtotal_minor"`
	TaxMinor       int64  `json:"tax_minor"`
	TotalMinor     int64  `json:"total_minor"`
	PaidMinor      int64  `json:"paid_minor"`
	CreditedMinor  int64  `json:"credited_minor"`
	DueAt          int64  `json:"due_at"`
	IssuedAt       int64  `json:"issued_at"`
	NeedsTaxReview bool   `json:"needs_tax_review"`
}

type BillingPaymentMethod struct {
	ID           string `json:"id"`
	ProviderID   string `json:"provider_id"`
	MethodType   string `json:"method_type"`
	DisplayLabel string `json:"display_label"`
	IsDefault    bool   `json:"is_default"`
	CreatedAt    int64  `json:"created_at"`
}

// BillingUsageSummary exposes account-scoped aggregates without returning
// individual usage observations or their potentially identifying dimensions.
type BillingUsageSummary struct {
	MeterID     string `json:"meter_id"`
	Name        string `json:"name"`
	MeterType   string `json:"meter_type"`
	ValueMicros int64  `json:"value_micros"`
	PeriodStart int64  `json:"period_start"`
	PeriodEnd   int64  `json:"period_end"`
}

// BillingWebhookSummary deliberately omits encrypted payload contents.
type BillingWebhookSummary struct {
	ProviderID    string `json:"provider_id"`
	EventID       string `json:"event_id"`
	EventType     string `json:"event_type"`
	State         string `json:"state"`
	Attempts      int    `json:"attempts"`
	LastErrorCode string `json:"last_error_code,omitempty"`
	ReceivedAt    int64  `json:"received_at"`
	ProcessedAt   int64  `json:"processed_at,omitempty"`
}

type BillingAccountSummary struct {
	ID            string `json:"id"`
	OwnerType     string `json:"owner_type"`
	OwnerID       int64  `json:"owner_id"`
	Name          string `json:"legal_name"`
	Email         string `json:"email"`
	Currency      string `json:"currency"`
	TaxID         string `json:"tax_id,omitempty"`
	TaxIDVerified bool   `json:"tax_id_verified"`
}

func (s *BillingService) ListAccounts(ctx context.Context, limit int) ([]BillingAccountSummary, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if limit < 1 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,owner_type,owner_id,legal_name,email,currency,tax_id,tax_id_verified FROM billing_accounts ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	items := make([]BillingAccountSummary, 0)
	for rows.Next() {
		var item BillingAccountSummary
		if err := rows.Scan(&item.ID, &item.OwnerType, &item.OwnerID, &item.Name, &item.Email, &item.Currency, &item.TaxID, &item.TaxIDVerified); err != nil {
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

func (s *BillingService) SaveTaxProviderCredentials(ctx context.Context, provider string, credentials map[string]string, actorType, actorID, ip string) error {
	provider = strings.ToLower(strings.TrimSpace(provider))
	var required []string
	var allowed map[string]bool
	switch provider {
	case "hmrc":
		required = []string{"client_id", "client_secret"}
		allowed = map[string]bool{"client_id": true, "client_secret": true, "environment": true}
	case "abr":
		required = []string{"authentication_guid"}
		allowed = map[string]bool{"authentication_guid": true}
	default:
		return ErrBillingUnsupported
	}
	for key, value := range credentials {
		if !allowed[key] || len(value) > 4096 {
			return ErrBillingInvalid
		}
	}
	for _, key := range required {
		if strings.TrimSpace(credentials[key]) == "" {
			return ErrBillingInvalid
		}
	}
	if env := credentials["environment"]; env != "" && env != "sandbox" && env != "production" {
		return ErrBillingInvalid
	}
	plain, err := json.Marshal(credentials)
	if err != nil {
		return ErrBillingInvalid
	}
	encrypted, err := appcrypto.EncryptGCM(s.encryptionKeySnapshot(), plain)
	if err != nil {
		return err
	}
	return s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO billing_tax_provider_credentials(provider_id,credentials_ciphertext,updated_at) VALUES(?,?,?) ON CONFLICT(provider_id) DO UPDATE SET credentials_ciphertext=excluded.credentials_ciphertext,updated_at=excluded.updated_at`, provider, encrypted, nowUnix()); err != nil {
			return err
		}
		return s.auditTx(ctx, tx, actorType, actorID, "tax_provider.credentials_saved", "tax_provider", provider, "", "success", "", ip, "")
	})
}

func (s *BillingService) TaxProviderCredentials(ctx context.Context, provider, actorType, actorID, ip string) (map[string]string, error) {
	provider = strings.ToLower(strings.TrimSpace(provider))
	var encrypted string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.db.QueryRowContext(queryCtx, `SELECT credentials_ciphertext FROM billing_tax_provider_credentials WHERE provider_id=?`, provider).Scan(&encrypted)
	cancelQuery()
	if err == sql.ErrNoRows {
		return nil, ErrBillingNotFound
	} else if err != nil {
		return nil, err
	}
	if err := s.audit(ctx, actorType, actorID, "tax_provider.credentials_accessed", "tax_provider", provider, "", "success", "", ip, ""); err != nil {
		return nil, err
	}
	plain, err := s.decryptStoredBillingValue(ctx, "billing_tax_provider_credentials", "credentials_ciphertext", provider, encrypted)
	if err != nil {
		return nil, err
	}
	var credentials map[string]string
	if err = json.Unmarshal(plain, &credentials); err != nil {
		return nil, err
	}
	return credentials, nil
}

func (s *BillingService) ListWebhookEvents(ctx context.Context, limit int) ([]BillingWebhookSummary, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if limit < 1 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT provider_id,provider_event_id,event_type,state,attempts,last_error_code,received_at,processed_at FROM billing_webhook_events ORDER BY received_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	items := make([]BillingWebhookSummary, 0)
	for rows.Next() {
		var item BillingWebhookSummary
		if err := rows.Scan(&item.ProviderID, &item.EventID, &item.EventType, &item.State, &item.Attempts, &item.LastErrorCode, &item.ReceivedAt, &item.ProcessedAt); err != nil {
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

// ListAccountUsage returns aggregates for usage that has already been recorded.
func (s *BillingService) ListAccountUsage(ctx context.Context, accountID string) ([]BillingUsageSummary, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, `SELECT m.id,m.name,m.meter_type,COALESCE(SUM(u.value_micros),0),COALESCE(MIN(u.period_start),0),COALESCE(MAX(u.period_end),0) FROM billing_usage_meters m LEFT JOIN billing_usage_records u ON u.meter_id=m.id AND u.account_id=? WHERE m.active=1 GROUP BY m.id,m.name,m.meter_type ORDER BY m.name,m.id`, accountID)
	if err != nil {
		return nil, err
	}
	items := make([]BillingUsageSummary, 0)
	for rows.Next() {
		var item BillingUsageSummary
		if err := rows.Scan(&item.MeterID, &item.Name, &item.MeterType, &item.ValueMicros, &item.PeriodStart, &item.PeriodEnd); err != nil {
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

// UpdatePlan edits an operator-authored plan without mutating historical invoices.
func (s *BillingService) UpdatePlan(ctx context.Context, p BillingPlan) error {
	p.ID = strings.TrimSpace(p.ID)
	p.Name = strings.TrimSpace(p.Name)
	p.Currency = strings.ToUpper(strings.TrimSpace(p.Currency))
	if p.ID == "" || p.Name == "" || len(p.Name) > 120 || !validBillingCurrency(p.Currency) || p.Monthly < 0 || p.Yearly < 0 || p.TrialDays < 0 || p.TrialDays > 365 || p.GraceDays < 0 || p.GraceDays > 90 {
		return ErrBillingInvalid
	}
	if p.Visibility != "public" && p.Visibility != "authenticated" && p.Visibility != "hidden" {
		return ErrBillingInvalid
	}
	if len(p.Limits) == 0 {
		p.Limits = json.RawMessage(`{}`)
	}
	var limits any
	if json.Unmarshal(p.Limits, &limits) != nil {
		return ErrBillingInvalid
	}
	result, err := s.writeExecContext(ctx, `UPDATE billing_plans SET name=?,description=?,currency=?,monthly_minor=?,yearly_minor=?,trial_days=?,grace_days=?,visibility=?,limits_json=?,active=?,updated_at=? WHERE id=?`, p.Name, p.Description, p.Currency, p.Monthly, p.Yearly, p.TrialDays, p.GraceDays, p.Visibility, string(p.Limits), p.Active, nowUnix(), p.ID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrBillingNotFound
	}
	return nil
}

// DeactivatePlan hides a plan from future purchases without deleting references.
func (s *BillingService) DeactivatePlan(ctx context.Context, id string) error {
	result, err := s.writeExecContext(ctx, `UPDATE billing_plans SET active=0,visibility='hidden',updated_at=? WHERE id=?`, nowUnix(), strings.TrimSpace(id))
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrBillingNotFound
	}
	return nil
}

// GetAccountByID returns one billing profile after the caller has authorized its owner.
func (s *BillingService) GetAccountByID(ctx context.Context, id string) (BillingAccount, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	account, err := scanBillingAccount(s.db.QueryRowContext(ctx, `SELECT id,owner_type,owner_id,legal_name,email,address_json,currency,locale,tax_id,tax_id_verified,created_at,updated_at FROM billing_accounts WHERE id=?`, strings.TrimSpace(id)))
	if errors.Is(err, sql.ErrNoRows) {
		return account, ErrBillingNotFound
	}
	return account, err
}

// AccountForOwner resolves the billing account without accepting an arbitrary account ID.
func (s *BillingService) AccountForOwner(ctx context.Context, ownerType string, ownerID int64) (BillingAccount, error) {
	return s.readBillingAccount(ctx, ownerType, ownerID)
}

// UpdateAccount updates the editable billing profile fields after owner authorization.
func (s *BillingService) UpdateAccount(ctx context.Context, account BillingAccount) error {
	account.Currency = strings.ToUpper(strings.TrimSpace(account.Currency))
	account.Locale = strings.ToLower(strings.TrimSpace(account.Locale))
	if account.Locale == "" {
		account.Locale = "en"
	}
	validLocale := false
	for _, lang := range i18n.SupportedLanguages() {
		if account.Locale == lang {
			validLocale = true
			break
		}
	}
	account.Name = strings.TrimSpace(account.Name)
	account.Email = strings.TrimSpace(account.Email)
	account.TaxID = strings.TrimSpace(account.TaxID)
	account.Address.Country = strings.ToUpper(strings.TrimSpace(account.Address.Country))
	account.Address.Region = strings.TrimSpace(account.Address.Region)
	account.Address.Line1 = strings.TrimSpace(account.Address.Line1)
	account.Address.Line2 = strings.TrimSpace(account.Address.Line2)
	account.Address.City = strings.TrimSpace(account.Address.City)
	account.Address.PostalCode = strings.TrimSpace(account.Address.PostalCode)
	if strings.TrimSpace(account.ID) == "" || account.Name == "" || len(account.Name) > 200 || len(account.Email) > 254 || !validBillingCurrency(account.Currency) || !validLocale || len(account.TaxID) > 100 || len(account.Address.Line1) > 200 || len(account.Address.Line2) > 200 || len(account.Address.City) > 100 || len(account.Address.Region) > 100 || len(account.Address.PostalCode) > 32 || (account.Address.Country != "" && len(account.Address.Country) != 2) {
		return ErrBillingInvalid
	}
	if account.Address.Country == "" && (account.Address.Line1 != "" || account.Address.Line2 != "" || account.Address.City != "" || account.Address.Region != "" || account.Address.PostalCode != "") {
		return ErrBillingInvalid
	}
	address, err := json.Marshal(account.Address)
	if err != nil {
		return ErrBillingInvalid
	}
	result, err := s.writeExecContext(ctx, `UPDATE billing_accounts SET legal_name=?,email=?,address_json=?,currency=?,locale=?,tax_id=?,tax_id_verified=CASE WHEN tax_id<>? THEN 0 ELSE tax_id_verified END,updated_at=? WHERE id=?`, account.Name, account.Email, string(address), account.Currency, account.Locale, account.TaxID, account.TaxID, nowUnix(), account.ID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrBillingNotFound
	}
	return nil
}

// ListAccountInvoices returns newest invoices for one authorized account.
func (s *BillingService) ListAccountInvoices(ctx context.Context, accountID string, limit int) ([]BillingInvoiceSummary, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if limit < 1 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,account_id,subscription_id,invoice_number,state,currency,subtotal_minor,tax_minor,total_minor,paid_minor,credited_minor,due_at,issued_at,needs_tax_review FROM billing_invoices WHERE account_id=? ORDER BY issued_at DESC LIMIT ?`, accountID, limit)
	if err != nil {
		return nil, err
	}
	items := make([]BillingInvoiceSummary, 0)
	for rows.Next() {
		var item BillingInvoiceSummary
		if err := rows.Scan(&item.ID, &item.AccountID, &item.SubscriptionID, &item.Number, &item.State, &item.Currency, &item.SubtotalMinor, &item.TaxMinor, &item.TotalMinor, &item.PaidMinor, &item.CreditedMinor, &item.DueAt, &item.IssuedAt, &item.NeedsTaxReview); err != nil {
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

// ListInvoices returns invoice metadata to an authenticated billing admin.
func (s *BillingService) ListInvoices(ctx context.Context, limit int) ([]BillingInvoiceSummary, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if limit < 1 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,account_id,subscription_id,invoice_number,state,currency,subtotal_minor,tax_minor,total_minor,paid_minor,credited_minor,due_at,issued_at,needs_tax_review FROM billing_invoices ORDER BY issued_at DESC,id LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	items := make([]BillingInvoiceSummary, 0)
	for rows.Next() {
		var item BillingInvoiceSummary
		if err := rows.Scan(&item.ID, &item.AccountID, &item.SubscriptionID, &item.Number, &item.State, &item.Currency, &item.SubtotalMinor, &item.TaxMinor, &item.TotalMinor, &item.PaidMinor, &item.CreditedMinor, &item.DueAt, &item.IssuedAt, &item.NeedsTaxReview); err != nil {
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

// AddPaymentMethod stores only an encrypted provider token, never card or bank data.
func (s *BillingService) CreatePaymentMethodSetup(ctx context.Context, accountID, returnURL, idempotencyKey string) (BillingCheckout, error) {
	if accountID == "" || idempotencyKey == "" || len(idempotencyKey) > 200 {
		return BillingCheckout{}, ErrBillingInvalid
	}
	var email string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.db.QueryRowContext(queryCtx, `SELECT email FROM billing_accounts WHERE id=?`, accountID).Scan(&email)
	cancelQuery()
	if errors.Is(err, sql.ErrNoRows) {
		return BillingCheckout{}, ErrBillingNotFound
	} else if err != nil {
		return BillingCheckout{}, err
	}
	if email == "" {
		return BillingCheckout{}, ErrBillingInvalid
	}
	var existingID, state, checkoutRef, checkoutURL, customerRef string
	var existingAccount string
	queryCtx, cancelQuery = context.WithTimeout(ctx, 5*time.Second)
	err = s.db.QueryRowContext(queryCtx, `SELECT id,account_id,state,checkout_reference,checkout_url,customer_reference FROM billing_payment_method_setups WHERE idempotency_key=?`, idempotencyKey).Scan(&existingID, &existingAccount, &state, &checkoutRef, &checkoutURL, &customerRef)
	cancelQuery()
	setupID := existingID
	if err == nil {
		if existingAccount != accountID {
			return BillingCheckout{}, ErrBillingConflict
		}
		if state == "PENDING" && checkoutRef != "" && checkoutURL != "" {
			return BillingCheckout{ProviderReference: checkoutRef, RedirectURL: checkoutURL, CustomerReference: customerRef}, nil
		}
		if state != "CREATING" && state != "UNKNOWN" {
			return BillingCheckout{}, ErrBillingConflict
		}
	} else if err != sql.ErrNoRows {
		return BillingCheckout{}, err
	} else {
		setupID, err = billingID()
		if err != nil {
			return BillingCheckout{}, err
		}
	}
	provider := s.providers["stripe"]
	setupProvider, ok := provider.(billingPaymentMethodSetupProvider)
	if !ok || !provider.Capabilities().PaymentMethods {
		return BillingCheckout{}, ErrBillingUnsupported
	}
	var enabled, testMode bool
	queryCtx, cancelQuery = context.WithTimeout(ctx, 5*time.Second)
	err = s.db.QueryRowContext(queryCtx, `SELECT enabled,test_mode FROM billing_providers WHERE id='stripe' AND state='ACTIVE'`).Scan(&enabled, &testMode)
	cancelQuery()
	if errors.Is(err, sql.ErrNoRows) {
		return BillingCheckout{}, ErrBillingUnsupported
	} else if err != nil {
		return BillingCheckout{}, err
	}
	if !enabled {
		return BillingCheckout{}, ErrBillingUnsupported
	}
	credentials, err := s.ProviderCredentials(ctx, "stripe")
	if err != nil {
		return BillingCheckout{}, err
	}
	if existingID == "" {
		now := nowUnix()
		if txErr := s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO billing_payment_method_setups(id,account_id,provider_id,state,idempotency_key,created_at,updated_at) VALUES(?,?,'stripe','CREATING',?,?,?)`, setupID, accountID, idempotencyKey, now, now)
			return err
		}); txErr != nil {
			return BillingCheckout{}, txErr
		}
	} else {
		if _, err = s.writeExecContext(ctx, `UPDATE billing_payment_method_setups SET state='CREATING',updated_at=? WHERE id=? AND state IN ('CREATING','UNKNOWN')`, nowUnix(), setupID); err != nil {
			return BillingCheckout{}, err
		}
	}
	checkout, err := setupProvider.CreatePaymentMethodSetup(ctx, BillingPaymentMethodSetupRequest{AccountID: accountID, AccountEmail: email, SetupID: setupID, ReturnURL: returnURL, IdempotencyKey: providerIdempotencyKey("stripe", idempotencyKey)}, credentials, testMode)
	if err != nil {
		_, _ = s.writeExecContext(ctx, `UPDATE billing_payment_method_setups SET state='UNKNOWN',updated_at=? WHERE id=? AND state='CREATING'`, nowUnix(), setupID)
		return BillingCheckout{}, err
	}
	if !validCheckoutRedirect("stripe", testMode, credentials, checkout.RedirectURL) {
		_, _ = s.writeExecContext(ctx, `UPDATE billing_payment_method_setups SET state='UNKNOWN',updated_at=? WHERE id=? AND state='CREATING'`, nowUnix(), setupID)
		return BillingCheckout{}, ErrBillingProvider
	}
	result, err := s.writeExecContext(ctx, `UPDATE billing_payment_method_setups SET customer_reference=?,checkout_reference=?,checkout_url=?,state='PENDING',updated_at=? WHERE id=? AND state='CREATING'`, checkout.CustomerReference, checkout.ProviderReference, checkout.RedirectURL, nowUnix(), setupID)
	if err != nil {
		return BillingCheckout{}, err
	}
	if changed, _ := result.RowsAffected(); changed != 1 {
		return BillingCheckout{}, ErrBillingConflict
	}
	return checkout, nil
}

func (s *BillingService) AddPaymentMethod(ctx context.Context, accountID, providerID, providerReference, methodType, label string) (BillingPaymentMethod, error) {
	providerID = strings.ToLower(strings.TrimSpace(providerID))
	providerReference = strings.TrimSpace(providerReference)
	methodType = strings.ToLower(strings.TrimSpace(methodType))
	label = strings.TrimSpace(label)
	if accountID == "" || providerReference == "" || len(providerReference) > 512 || methodType == "" || len(methodType) > 32 || len(label) > 80 {
		return BillingPaymentMethod{}, ErrBillingInvalid
	}
	if providerID == "stripe" {
		customer, method, ok := strings.Cut(providerReference, ":")
		if !ok || !strings.HasPrefix(customer, "cus_") || !strings.HasPrefix(method, "pm_") || strings.Contains(method, ":") {
			return BillingPaymentMethod{}, ErrBillingInvalid
		}
	}
	var enabled bool
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.db.QueryRowContext(queryCtx, `SELECT enabled FROM billing_providers WHERE id=?`, providerID).Scan(&enabled)
	cancelQuery()
	if errors.Is(err, sql.ErrNoRows) {
		return BillingPaymentMethod{}, ErrBillingNotFound
	} else if err != nil {
		return BillingPaymentMethod{}, err
	}
	adapter, ok := s.providers[providerID]
	if !enabled || !ok || !adapter.Capabilities().PaymentMethods {
		return BillingPaymentMethod{}, ErrBillingUnsupported
	}
	encrypted, err := appcrypto.EncryptGCM(s.encryptionKeySnapshot(), []byte(providerReference))
	if err != nil {
		return BillingPaymentMethod{}, err
	}
	id, err := billingID()
	if err != nil {
		return BillingPaymentMethod{}, err
	}
	now := nowUnix()
	_, err = s.writeExecContext(ctx, `INSERT INTO billing_payment_methods(id,account_id,provider_id,provider_reference,method_type,display_label,is_default,created_at) VALUES(?,?,?,?,?,?,0,?)`, id, accountID, providerID, encrypted, methodType, label, now)
	if err != nil {
		return BillingPaymentMethod{}, err
	}
	return BillingPaymentMethod{ID: id, ProviderID: providerID, MethodType: methodType, DisplayLabel: label, CreatedAt: now}, nil
}

// ListPaymentMethods returns token-free method metadata.
func (s *BillingService) ListPaymentMethods(ctx context.Context, accountID string) ([]BillingPaymentMethod, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, `SELECT id,provider_id,method_type,display_label,is_default,created_at FROM billing_payment_methods WHERE account_id=? ORDER BY created_at DESC`, accountID)
	if err != nil {
		return nil, err
	}
	items := make([]BillingPaymentMethod, 0)
	for rows.Next() {
		var item BillingPaymentMethod
		if err := rows.Scan(&item.ID, &item.ProviderID, &item.MethodType, &item.DisplayLabel, &item.IsDefault, &item.CreatedAt); err != nil {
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

// DeletePaymentMethod removes a token belonging to one authorized account.
func (s *BillingService) DeletePaymentMethod(ctx context.Context, accountID, id string) error {
	result, err := s.writeExecContext(ctx, `DELETE FROM billing_payment_methods WHERE account_id=? AND id=?`, accountID, id)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrBillingNotFound
	}
	return nil
}

// GetAccountInvoice returns an immutable issued invoice and its item snapshot.
func (s *BillingService) GetAccountInvoice(ctx context.Context, accountID, invoiceID string) (BillingInvoice, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var invoice BillingInvoice
	var snapshot string
	err := s.db.QueryRowContext(ctx, `SELECT id,account_id,subscription_id,invoice_number,state,currency,subtotal_minor,tax_minor,total_minor,paid_minor,credited_minor,due_at,issued_at,needs_tax_review,snapshot_json FROM billing_invoices WHERE account_id=? AND id=?`, accountID, invoiceID).Scan(&invoice.ID, &invoice.AccountID, &invoice.SubscriptionID, &invoice.Number, &invoice.State, &invoice.Currency, &invoice.SubtotalMinor, &invoice.TaxMinor, &invoice.TotalMinor, &invoice.PaidMinor, &invoice.CreditedMinor, &invoice.DueAt, &invoice.IssuedAt, &invoice.NeedsTaxReview, &snapshot)
	if errors.Is(err, sql.ErrNoRows) {
		return invoice, ErrBillingNotFound
	}
	if err != nil {
		return invoice, err
	}
	if snapshot != "" {
		var stored BillingInvoice
		if json.Unmarshal([]byte(snapshot), &stored) == nil {
			invoice.BillingAddress = stored.BillingAddress
			invoice.TaxIDSnapshot = stored.TaxIDSnapshot
			invoice.TaxIDVerifiedSnapshot = stored.TaxIDVerifiedSnapshot
			invoice.TaxRecords = stored.TaxRecords
		}
	}
	rows, err := s.db.QueryContext(ctx, `SELECT description,service_type,quantity,unit_minor,tax_rate_bps FROM billing_invoice_items WHERE invoice_id=? ORDER BY id`, invoiceID)
	if err != nil {
		return invoice, err
	}
	for rows.Next() {
		var item BillingInvoiceItem
		if err := rows.Scan(&item.Description, &item.ServiceType, &item.Quantity, &item.UnitMinor, &item.TaxRateBPS); err != nil {
			return invoice, errors.Join(err, rows.Close())
		}
		invoice.Items = append(invoice.Items, item)
	}
	if err := rows.Err(); err != nil {
		return invoice, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return invoice, err
	}
	return invoice, nil
}

func (s *BillingService) SubscriptionInvoiceID(ctx context.Context, accountID, subscriptionID string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT id FROM billing_invoices WHERE account_id=? AND subscription_id=? ORDER BY issued_at DESC,id DESC LIMIT 1`, accountID, subscriptionID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrBillingNotFound
	}
	return id, err
}

func (s *BillingService) SubscriptionPlanChangeInvoiceID(ctx context.Context, accountID, subscriptionID, planID, cycle string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT i.id FROM billing_invoices i JOIN billing_invoice_items ii ON ii.invoice_id=i.id WHERE i.account_id=? AND i.subscription_id=? AND ii.description=(SELECT name||' plan change subscription ('||?||')' FROM billing_plans WHERE id=?) ORDER BY i.issued_at DESC,i.id DESC LIMIT 1`, accountID, subscriptionID, cycle, planID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrBillingNotFound
	}
	return id, err
}

func (s *BillingService) SubscriptionAccountID(ctx context.Context, subscriptionID string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var accountID string
	err := s.db.QueryRowContext(ctx, `SELECT account_id FROM billing_subscriptions WHERE id=?`, strings.TrimSpace(subscriptionID)).Scan(&accountID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrBillingNotFound
	}
	return accountID, err
}

func (s *BillingService) InvoiceAccountID(ctx context.Context, invoiceID string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var accountID string
	err := s.db.QueryRowContext(ctx, `SELECT account_id FROM billing_invoices WHERE id=?`, strings.TrimSpace(invoiceID)).Scan(&accountID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrBillingNotFound
	}
	return accountID, err
}

func (s *BillingService) PaymentMethodAccountID(ctx context.Context, methodID string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var accountID string
	err := s.db.QueryRowContext(ctx, `SELECT account_id FROM billing_payment_methods WHERE id=?`, strings.TrimSpace(methodID)).Scan(&accountID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrBillingNotFound
	}
	return accountID, err
}

// CreateCheckout reserves one payment attempt before reaching an external
// provider. Ambiguous responses are never retried through another provider.
func (s *BillingService) CreateCheckout(ctx context.Context, accountID, invoiceID, returnURL, idem, actorType, actorID, ip string) (BillingCheckout, string, error) {
	accountID, invoiceID, idem = strings.TrimSpace(accountID), strings.TrimSpace(invoiceID), strings.TrimSpace(idem)
	if accountID == "" || invoiceID == "" || idem == "" {
		return BillingCheckout{}, "", ErrBillingInvalid
	}
	var planID, currency, subscriptionID string
	var amount int64
	var state string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 15*time.Second)
	err := s.db.QueryRowContext(queryCtx, `SELECT i.state,i.currency,i.total_minor-i.paid_minor-i.credited_minor,COALESCE(i.subscription_id,''),COALESCE(s.plan_id,'') FROM billing_invoices i LEFT JOIN billing_subscriptions s ON s.id=i.subscription_id WHERE i.id=? AND i.account_id=?`, invoiceID, accountID).Scan(&state, &currency, &amount, &subscriptionID, &planID)
	cancelQuery()
	if errors.Is(err, sql.ErrNoRows) {
		return BillingCheckout{}, "", ErrBillingNotFound
	}
	if err != nil {
		return BillingCheckout{}, "", err
	}
	if (state != "ISSUED" && state != "DUE" && state != "OVERDUE" && state != "PARTIAL") || amount <= 0 {
		return BillingCheckout{}, "", ErrBillingConflict
	}
	providers, err := s.ProvidersInPriorityOrder(ctx)
	if err != nil {
		return BillingCheckout{}, "", err
	}
	key := "checkout:" + invoiceID + ":" + idem
	for _, providerID := range providers {
		adapter := s.providers[providerID]
		if adapter == nil || !adapter.Capabilities().Checkout {
			continue
		}
		credentials, err := s.ProviderCredentials(ctx, providerID)
		if err != nil {
			return BillingCheckout{}, "", err
		}
		var testMode bool
		queryCtx, cancelQuery = context.WithTimeout(ctx, 5*time.Second)
		err = s.db.QueryRowContext(queryCtx, `SELECT test_mode FROM billing_providers WHERE id=? AND enabled=? AND state='ACTIVE'`, providerID, true).Scan(&testMode)
		cancelQuery()
		if err != nil {
			return BillingCheckout{}, "", err
		}
		attemptID, err := billingID()
		if err != nil {
			return BillingCheckout{}, "", err
		}
		err = s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO billing_payment_attempts(id,account_id,subscription_id,invoice_id,provider_id,amount_minor,currency,state,idempotency_key,created_at,updated_at) VALUES(?,?,?,?,?,?,?,'CREATING',?,?,?)`, attemptID, accountID, subscriptionID, invoiceID, providerID, amount, currency, key, nowUnix(), nowUnix())
			if err != nil {
				if strings.Contains(strings.ToLower(err.Error()), "unique") {
					return ErrBillingConflict
				}
				return err
			}
			return s.auditTx(ctx, tx, actorType, actorID, "checkout.started", "invoice", invoiceID, providerID, "pending", "", ip, key)
		})
		if err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "unique") {
				return BillingCheckout{}, "", ErrBillingConflict
			}
			return BillingCheckout{}, "", err
		}
		checkout, providerErr := adapter.CreateCheckout(ctx, BillingCheckoutRequest{AccountID: accountID, PlanID: planID, InvoiceID: invoiceID, AmountMinor: amount, Currency: currency, ReturnURL: returnURL, IdempotencyKey: providerIdempotencyKey(providerID, idem)}, credentials, testMode)
		if providerErr != nil {
			s.markCheckoutUnknown(ctx, attemptID, providerID, invoiceID, actorType, actorID, ip, key)
			return BillingCheckout{}, "", fmt.Errorf("provider %s checkout outcome is unknown: %w", providerID, providerErr)
		}
		if !validCheckoutRedirect(providerID, testMode, credentials, checkout.RedirectURL) {
			s.markCheckoutUnknown(ctx, attemptID, providerID, invoiceID, actorType, actorID, ip, key)
			return BillingCheckout{}, "", ErrBillingProvider
		}
		if _, err := s.writeExecContext(ctx, `UPDATE billing_payment_attempts SET provider_reference=?,state='PENDING',updated_at=? WHERE id=? AND state='CREATING'`, checkout.ProviderReference, nowUnix(), attemptID); err != nil {
			return BillingCheckout{}, "", err
		}
		if err := s.audit(ctx, actorType, actorID, "checkout.created", "invoice", invoiceID, providerID, "success", "", ip, key); err != nil {
			return BillingCheckout{}, "", err
		}
		return checkout, providerID, nil
	}
	return BillingCheckout{}, "", ErrBillingUnsupported
}

func (s *BillingService) markCheckoutUnknown(ctx context.Context, attemptID, providerID, invoiceID, actorType, actorID, ip, key string) {
	_, _ = s.writeExecContext(ctx, `UPDATE billing_payment_attempts SET state='UNKNOWN',error_code='PROVIDER_OUTCOME_UNKNOWN',updated_at=? WHERE id=? AND state='CREATING'`, nowUnix(), attemptID)
	_ = s.audit(ctx, actorType, actorID, "checkout.outcome_unknown", "invoice", invoiceID, providerID, "failure", "PROVIDER_OUTCOME_UNKNOWN", ip, key)
}

func providerIdempotencyKey(providerID, key string) string {
	if providerID != "paypal" {
		return key
	}
	digest := sha256.Sum256([]byte(key))
	return hex.EncodeToString(digest[:16])
}

func validCheckoutRedirect(providerID string, testMode bool, credentials map[string]string, raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Port() != "" && parsed.Port() != "443" {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	switch providerID {
	case "stripe":
		return host == "checkout.stripe.com"
	case "paypal":
		if testMode {
			return host == "www.sandbox.paypal.com"
		}
		return host == "www.paypal.com"
	case "paddle":
		return host != "" && host == strings.ToLower(strings.TrimSpace(credentials["checkout_domain"]))
	default:
		return false
	}
}

// ListAccountSubscriptions returns subscriptions for the authorized billing account.
func (s *BillingService) ListAccountSubscriptions(ctx context.Context, accountID string) ([]BillingSubscription, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, `SELECT id,account_id,plan_id,state,cycle,currency,period_start,period_end,trial_end,cancel_at_period_end,pending_plan_id,pending_change_at FROM billing_subscriptions WHERE account_id=? ORDER BY created_at DESC`, accountID)
	if err != nil {
		return nil, err
	}
	items := make([]BillingSubscription, 0)
	for rows.Next() {
		var item BillingSubscription
		if err := rows.Scan(&item.ID, &item.AccountID, &item.PlanID, &item.State, &item.Cycle, &item.Currency, &item.PeriodStart, &item.PeriodEnd, &item.TrialEnd, &item.CancelAtPeriodEnd, &item.PendingPlanID, &item.PendingChangeAt); err != nil {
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

// GetAccountSubscription returns a subscription only when it belongs to the given account.
func (s *BillingService) GetAccountSubscription(ctx context.Context, accountID, id string) (BillingSubscription, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var item BillingSubscription
	err := s.db.QueryRowContext(ctx, `SELECT id,account_id,plan_id,state,cycle,currency,period_start,period_end,trial_end,cancel_at_period_end,pending_plan_id,pending_change_at FROM billing_subscriptions WHERE account_id=? AND id=?`, accountID, id).Scan(&item.ID, &item.AccountID, &item.PlanID, &item.State, &item.Cycle, &item.Currency, &item.PeriodStart, &item.PeriodEnd, &item.TrialEnd, &item.CancelAtPeriodEnd, &item.PendingPlanID, &item.PendingChangeAt)
	if errors.Is(err, sql.ErrNoRows) {
		return item, ErrBillingNotFound
	}
	return item, err
}

// RequestSubscriptionCancellation schedules cancellation at period end by default.
func (s *BillingService) RequestSubscriptionCancellation(ctx context.Context, id string, immediate, confirmed bool, idem string) error {
	if strings.TrimSpace(id) == "" || strings.TrimSpace(idem) == "" || (immediate && !confirmed) {
		return ErrBillingInvalid
	}
	return s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		var accountID, state string
		var cancelAtPeriodEnd bool
		if err := tx.QueryRowContext(ctx, `SELECT account_id,state,cancel_at_period_end FROM billing_subscriptions WHERE id=?`, id).Scan(&accountID, &state, &cancelAtPeriodEnd); errors.Is(err, sql.ErrNoRows) {
			return ErrBillingNotFound
		} else if err != nil {
			return err
		}
		if state != "ACTIVE" && state != "TRIALING" {
			return ErrBillingConflict
		}
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM billing_events WHERE idempotency_key=?`, idem).Scan(&exists); err != nil {
			return err
		}
		if exists > 0 {
			return nil
		}
		now := nowUnix()
		nextState := state
		if immediate {
			nextState = "CANCELLED"
		}
		flag := !immediate
		if _, err := tx.ExecContext(ctx, `UPDATE billing_subscriptions SET state=?,cancel_at_period_end=?,cancelled_at=?,updated_at=? WHERE id=?`, nextState, flag, map[bool]int64{true: now, false: 0}[immediate], now, id); err != nil {
			return err
		}
		eventID, err := billingID()
		if err != nil {
			return err
		}
		eventName := "cancellation_scheduled"
		if immediate {
			eventName = "cancelled_immediately"
		}
		payload, _ := json.Marshal(map[string]any{"immediate": immediate, "confirmed": confirmed})
		if _, err := tx.ExecContext(ctx, `INSERT INTO billing_events(id,subscription_id,account_id,event_type,old_state,new_state,payload_json,idempotency_key,created_at) VALUES(?,?,?,?,?,?,?,?,?)`, eventID, id, accountID, eventName, state, nextState, string(payload), idem, now); err != nil {
			return err
		}
		if err := s.auditTx(ctx, tx, "user", accountID, eventName, "subscription", id, "", "success", "", "", idem); err != nil {
			return err
		}
		return nil
	})
}

// ResumeSubscription cancels a pending end-of-period cancellation.
func (s *BillingService) ResumeSubscription(ctx context.Context, id, idem string) error {
	id, idem = strings.TrimSpace(id), strings.TrimSpace(idem)
	if id == "" || idem == "" {
		return ErrBillingInvalid
	}
	return s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		var accountID, state string
		var cancelAtPeriodEnd bool
		if err := tx.QueryRowContext(ctx, `SELECT account_id,state,cancel_at_period_end FROM billing_subscriptions WHERE id=?`, id).Scan(&accountID, &state, &cancelAtPeriodEnd); errors.Is(err, sql.ErrNoRows) {
			return ErrBillingNotFound
		} else if err != nil {
			return err
		}
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM billing_events WHERE idempotency_key=?`, idem).Scan(&exists); err != nil {
			return err
		}
		if exists > 0 {
			return nil
		}
		if (state != "ACTIVE" && state != "TRIALING") || !cancelAtPeriodEnd {
			return ErrBillingConflict
		}
		if _, err := tx.ExecContext(ctx, `UPDATE billing_subscriptions SET cancel_at_period_end=0,updated_at=? WHERE id=?`, nowUnix(), id); err != nil {
			return err
		}
		eventID, err := billingID()
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO billing_events(id,subscription_id,account_id,event_type,old_state,new_state,payload_json,idempotency_key,created_at) VALUES(?,?,?,?,?,?,?,?,?)`, eventID, id, accountID, "cancellation_resumed", state, state, "{}", idem, nowUnix()); err != nil {
			return err
		}
		if err := s.auditTx(ctx, tx, "user", accountID, "cancellation_resumed", "subscription", id, "", "success", "", "", idem); err != nil {
			return err
		}
		return nil
	})
}

// StoreWebhookEvent encrypts and durably records a verified provider event exactly once.
func (s *BillingService) StoreWebhookEvent(ctx context.Context, providerID string, event BillingWebhook) (bool, error) {
	providerID = strings.TrimSpace(providerID)
	event.EventID = strings.TrimSpace(event.EventID)
	event.EventType = strings.TrimSpace(event.EventType)
	if providerID == "" || event.EventID == "" || event.EventType == "" || len(event.Payload) == 0 || len(event.Payload) > 1<<20 || !json.Valid(event.Payload) {
		return false, ErrBillingInvalid
	}
	ciphertext, err := appcrypto.EncryptGCM(s.encryptionKeySnapshot(), event.Payload)
	if err != nil {
		return false, err
	}
	id, err := billingID()
	if err != nil {
		return false, err
	}
	result, err := s.writeExecContext(ctx, `INSERT INTO billing_webhook_events(id,provider_id,provider_event_id,event_type,payload_ciphertext,state,received_at) VALUES(?,?,?,?,?,'RECEIVED',?) ON CONFLICT(provider_id,provider_event_id) DO NOTHING`, id, providerID, event.EventID, event.EventType, ciphertext, nowUnix())
	if err != nil {
		return false, err
	}
	inserted, err := result.RowsAffected()
	return inserted == 1, err
}

// AcceptWebhook verifies the provider signature, encrypts the payload and durably records it once.
func (s *BillingService) AcceptWebhook(ctx context.Context, providerID string, body []byte, headers httpHeader) (bool, error) {
	providerID = strings.ToLower(strings.TrimSpace(providerID))
	provider, ok := s.providers[providerID]
	if !ok {
		return false, ErrBillingUnsupported
	}
	event, err := provider.ValidateWebhook(ctx, body, headers)
	if err != nil {
		return false, err
	}
	return s.StoreWebhookEvent(ctx, providerID, event)
}

// ListInvoiceAudit returns append-only audit rows for authorized administrators.
func (s *BillingService) ListAudit(ctx context.Context, limit int) ([]map[string]any, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if limit < 1 || limit > 1000 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,actor_type,actor_id,action,target_type,target_id,provider_id,result,result_code,ip_address,correlation_id,created_at FROM billing_audit_log ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	var items []map[string]any
	for rows.Next() {
		item := map[string]any{}
		var fields [12]any
		for i := range fields {
			fields[i] = new(any)
		}
		if err := rows.Scan(fields[:]...); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		keys := []string{"id", "actor_type", "actor_id", "action", "target_type", "target_id", "provider_id", "result", "result_code", "ip_address", "correlation_id", "created_at"}
		for i, key := range keys {
			item[key] = *fields[i].(*any)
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

// RunScheduled executes a named idempotent billing maintenance task.
func (s *BillingService) RunScheduled(ctx context.Context, taskName string) error {
	switch taskName {
	case "billing_renewals":
		if err := s.processBillingRenewals(ctx); err != nil {
			return err
		}
		return s.deliverBillingNotifications(ctx, 100)
	case "billing_manual_renewal_notices":
		if err := s.processManualRenewalNotices(ctx); err != nil {
			return err
		}
		return s.deliverBillingNotifications(ctx, 100)
	case "billing_subscription_notices":
		if err := s.processSubscriptionNotices(ctx); err != nil {
			return err
		}
		return s.deliverBillingNotifications(ctx, 100)
	case "billing_usage_hourly":
		return s.aggregateUsageWindow(ctx, "hourly")
	case "billing_usage_periods":
		if err := s.aggregateUsageWindow(ctx, "daily"); err != nil {
			return err
		}
		if err := s.aggregateUsageWindow(ctx, "weekly"); err != nil {
			return err
		}
		if err := s.aggregateUsageWindow(ctx, "monthly"); err != nil {
			return err
		}
		return s.aggregateCustomUsagePeriods(ctx)
	case "billing_provider_health":
		providers, err := s.ListProviders(ctx)
		if err != nil {
			return err
		}
		var failures []error
		for _, provider := range providers {
			if !provider.Enabled || provider.ID == "manual" {
				continue
			}
			if err := s.TestProvider(ctx, provider.ID, "system", "scheduler", ""); err != nil {
				failures = append(failures, fmt.Errorf("provider %s health check failed", provider.ID))
			}
		}
		return errors.Join(failures...)
	case "billing_reconciliation":
		return s.reconcileInvoices(ctx)
	case "billing_webhook_retry":
		return s.ProcessWebhookEvents(ctx)
	default:
		return fmt.Errorf("unknown billing scheduled task %q", taskName)
	}
}

func (s *BillingService) reconcileInvoices(ctx context.Context) error {
	return s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		var err error
		rows, err := tx.QueryContext(ctx, `SELECT id,account_id,state,total_minor,paid_minor,credited_minor,due_at FROM billing_invoices WHERE state IN ('ISSUED','DUE','OVERDUE','PARTIAL','PARTIALLY_CREDITED') ORDER BY id`)
		if err != nil {
			return err
		}
		type row struct {
			id, account, state         string
			total, paid, credited, due int64
		}
		var items []row
		for rows.Next() {
			var item row
			if err := rows.Scan(&item.id, &item.account, &item.state, &item.total, &item.paid, &item.credited, &item.due); err != nil {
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
		now := nowUnix()
		for _, item := range items {
			next := item.state
			switch {
			case item.credited >= item.total:
				next = "CREDITED"
			case item.credited > 0:
				next = "PARTIALLY_CREDITED"
			case item.paid+item.credited >= item.total:
				next = "PAID"
			case item.paid > 0:
				next = "PARTIAL"
			case item.due > 0 && item.due <= now:
				next = "OVERDUE"
			case item.state == "OVERDUE" && item.due > now:
				next = "DUE"
			}
			if next == item.state {
				continue
			}
			if _, err := tx.ExecContext(ctx, `UPDATE billing_invoices SET state=? WHERE id=? AND state=? AND paid_minor=? AND credited_minor=?`, next, item.id, item.state, item.paid, item.credited); err != nil {
				return err
			}
			if err := s.auditTx(ctx, tx, "system", "scheduler", "invoice.reconciled", "invoice", item.id, "", "success", "", "", fmt.Sprintf("reconcile:%s:%s:%d", item.id, next, now)); err != nil {
				return err
			}
		}
		return nil
	})
}
