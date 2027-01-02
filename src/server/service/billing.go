package service

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"regexp"
	"strings"
	"sync"
	"time"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/server/store"
)

var (
	ErrBillingInvalid        = errors.New("billing validation failed")
	ErrBillingNotFound       = errors.New("billing record not found")
	ErrBillingConflict       = errors.New("billing state conflict")
	ErrBillingProvider       = errors.New("billing provider unavailable")
	ErrBillingUnsupported    = errors.New("billing capability unsupported")
	ErrBillingDeclined       = errors.New("billing payment declined")
	ErrBillingActionRequired = errors.New("billing payment requires customer action")
	billingCurrencyPattern   = regexp.MustCompile(`^[A-Z]{3}$`)
	billingIdentifier        = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,63}$`)
)

const billingPreviousEncryptionKeyQueryTimeout = 15 * time.Second

// BillingProvider describes the operations a configured external processor
// can support. Methods are intentionally capability-based: providers that do
// not support a method must report that capability as false in Capabilities.
type BillingProvider interface {
	ID() string
	Capabilities() BillingCapabilities
	ValidateCredentials(context.Context, map[string]string, bool) error
	CreateCheckout(context.Context, BillingCheckoutRequest, map[string]string, bool) (BillingCheckout, error)
	Refund(context.Context, BillingRefundRequest, map[string]string, bool) error
	ValidateWebhook(context.Context, []byte, httpHeader) (BillingWebhook, error)
}

// BillingCapabilities records provider support without implying that every
// provider exposes the same payment or subscription operations.
type BillingCapabilities struct {
	Checkout              bool `json:"checkout"`
	Recurring             bool `json:"recurring"`
	Refund                bool `json:"refund"`
	ManualCapture         bool `json:"manual_capture"`
	PaymentMethods        bool `json:"payment_methods"`
	TaxCalculation        bool `json:"tax_calculation"`
	Authorization         bool `json:"authorization"`
	ProviderSubscriptions bool `json:"provider_subscriptions"`
	TransactionLookup     bool `json:"transaction_lookup"`
	TransactionListing    bool `json:"transaction_listing"`
}

type BillingTransaction struct {
	ID          string `json:"id"`
	Status      string `json:"status"`
	AmountMinor int64  `json:"amount_minor"`
	Currency    string `json:"currency"`
}

// BillingProviderLifecycle is the full optional processor lifecycle contract.
// Adapters must return ErrBillingUnsupported for operations they do not expose.
type BillingProviderLifecycle interface {
	Authorize(context.Context, BillingCheckoutRequest, map[string]string, bool) (string, error)
	Capture(context.Context, string, int64, string, string, map[string]string, bool) (string, error)
	CreateProviderSubscription(context.Context, BillingCheckoutRequest, map[string]string, bool) (string, error)
	CancelProviderSubscription(context.Context, string, map[string]string, bool) error
	LookupTransaction(context.Context, string, map[string]string, bool) (BillingTransaction, error)
	ListTransactions(context.Context, string, map[string]string, bool) ([]BillingTransaction, error)
}

type BillingRecurringChargeRequest struct {
	AccountID              string
	InvoiceID              string
	CustomerReference      string
	PaymentMethodReference string
	AmountMinor            int64
	Currency               string
	IdempotencyKey         string
}

type billingRecurringCharger interface {
	ChargeRecurring(context.Context, BillingRecurringChargeRequest, map[string]string, bool) (string, error)
}

// BillingCheckoutRequest is the server-validated checkout input.
type BillingCheckoutRequest struct {
	AccountID      string
	PlanID         string
	InvoiceID      string
	AmountMinor    int64
	Currency       string
	ReturnURL      string
	IdempotencyKey string
}

type BillingPaymentMethodSetupRequest struct {
	AccountID      string
	AccountEmail   string
	SetupID        string
	ReturnURL      string
	IdempotencyKey string
}

type billingPaymentMethodSetupProvider interface {
	CreatePaymentMethodSetup(context.Context, BillingPaymentMethodSetupRequest, map[string]string, bool) (BillingCheckout, error)
}

// BillingCheckout contains only redirect and opaque provider identifiers.
type BillingCheckout struct {
	ProviderReference string `json:"provider_reference"`
	RedirectURL       string `json:"redirect_url"`
	CustomerReference string `json:"-"`
}

// BillingRefundRequest identifies a previously captured payment.
type BillingRefundRequest struct {
	PaymentAttemptID  string
	ProviderReference string
	AmountMinor       int64
	Currency          string
	IdempotencyKey    string
}

// BillingWebhook is the normalized event accepted after provider signature
// verification.
type BillingWebhook struct {
	EventID   string
	EventType string
	Reference string
	Payload   json.RawMessage
}

// httpHeader narrows provider webhook validation to the small header lookup
// surface required by the adapters.
type httpHeader interface {
	Get(string) string
}

// BillingProviderInfo is safe to return to browser clients.
type BillingProviderInfo struct {
	ID           string              `json:"id"`
	Name         string              `json:"name"`
	Category     string              `json:"category"`
	State        string              `json:"state"`
	Enabled      bool                `json:"enabled"`
	TestMode     bool                `json:"test_mode"`
	Priority     int                 `json:"priority"`
	Capabilities BillingCapabilities `json:"capabilities"`
}

// BillingService provides database-backed plans, subscriptions, invoices,
// usage, providers, webhooks, and immutable audit events.
type BillingService struct {
	db            store.DatabaseAccess
	store         *store.Store
	keyMu         sync.RWMutex
	key           []byte
	previousKey   []byte
	previousUntil time.Time
	providers     map[string]BillingProvider
	notifier      func(context.Context, string, string, string, string) error
}

func (s *BillingService) writeExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return s.writeExecContextWithTimeout(ctx, 10*time.Second, query, args...)
}

func (s *BillingService) writeExecContextWithTimeout(ctx context.Context, timeout time.Duration, query string, args ...any) (sql.Result, error) {
	if writer, ok := s.db.(interface {
		ExecContextWithTimeout(context.Context, time.Duration, string, ...any) (sql.Result, error)
	}); ok {
		return writer.ExecContextWithTimeout(ctx, timeout, query, args...)
	}
	writeCtx, cancelWrite := context.WithTimeout(ctx, timeout)
	defer cancelWrite()
	return s.db.ExecContext(writeCtx, query, args...)
}

// SetEncryptionKey replaces the runtime key after root-key rotation.
func (s *BillingService) SetEncryptionKey(key []byte) error {
	if s == nil || len(key) != appcrypto.KeySize {
		return errors.New("billing encryption key must be 32 bytes")
	}
	s.keyMu.Lock()
	s.key = append([]byte(nil), key...)
	s.keyMu.Unlock()
	s.refreshPreviousEncryptionKey()
	return nil
}

func (s *BillingService) encryptionKeySnapshot() []byte {
	s.keyMu.RLock()
	defer s.keyMu.RUnlock()
	return append([]byte(nil), s.key...)
}

func (s *BillingService) previousEncryptionKeySnapshot() []byte {
	s.keyMu.RLock()
	defer s.keyMu.RUnlock()
	if !time.Now().UTC().Before(s.previousUntil) {
		return nil
	}
	return append([]byte(nil), s.previousKey...)
}

func (s *BillingService) refreshPreviousEncryptionKey() {
	if s == nil || s.store == nil || s.store.ServerDB == nil {
		return
	}
	current := s.encryptionKeySnapshot()
	var wrapped, expires string
	ctx, cancel := context.WithTimeout(context.Background(), billingPreviousEncryptionKeyQueryTimeout)
	defer cancel()
	err := s.store.ServerDB.QueryRowContext(ctx, `SELECT p.value,u.value FROM app_secrets p JOIN app_secrets u ON u.name='encryption_key_previous_until' WHERE p.name='encryption_key_previous'`).Scan(&wrapped, &expires)
	if err != nil || !strings.HasPrefix(wrapped, "enc:v1:") {
		s.keyMu.Lock()
		s.previousKey = nil
		s.previousUntil = time.Time{}
		s.keyMu.Unlock()
		return
	}
	until, err := time.Parse(time.RFC3339, expires)
	if err != nil || !time.Now().UTC().Before(until) {
		s.keyMu.Lock()
		s.previousKey = nil
		s.previousUntil = time.Time{}
		s.keyMu.Unlock()
		return
	}
	previous, err := appcrypto.DecryptGCM(current, strings.TrimPrefix(wrapped, "enc:v1:"))
	if err != nil || len(previous) != appcrypto.KeySize {
		s.keyMu.Lock()
		s.previousKey = nil
		s.previousUntil = time.Time{}
		s.keyMu.Unlock()
		return
	}
	s.keyMu.Lock()
	s.previousKey = append([]byte(nil), previous...)
	s.previousUntil = until
	s.keyMu.Unlock()
}

func (s *BillingService) decryptStoredBillingValue(ctx context.Context, table, column, rowID, encrypted string) ([]byte, error) {
	keyColumns := map[string]map[string]string{
		"billing_providers":                {"credentials_ciphertext": "id"},
		"billing_tax_provider_credentials": {"credentials_ciphertext": "provider_id"},
		"billing_payment_methods":          {"provider_reference": "id"},
		"billing_webhook_events":           {"payload_ciphertext": "id"},
	}
	keyColumn, ok := keyColumns[table][column]
	if !ok {
		return nil, errors.New("unsupported encrypted billing field")
	}
	current := s.encryptionKeySnapshot()
	plain, currentErr := appcrypto.DecryptGCM(current, encrypted)
	if currentErr == nil {
		return plain, nil
	}
	previous := s.previousEncryptionKeySnapshot()
	if len(previous) != appcrypto.KeySize {
		slog.Warn("security.decrypt_failed", "table", table, "row_id", rowID)
		return nil, currentErr
	}
	plain, err := appcrypto.DecryptGCM(previous, encrypted)
	if err != nil {
		slog.Warn("security.decrypt_failed", "table", table, "row_id", rowID)
		return nil, err
	}
	resealed, err := appcrypto.EncryptGCM(current, plain)
	if err != nil {
		return nil, err
	}
	query := `UPDATE ` + table + ` SET ` + column + `=? WHERE ` + keyColumn + `=? AND ` + column + `=?`
	if _, err := s.writeExecContext(ctx, query, resealed, rowID, encrypted); err != nil {
		return nil, fmt.Errorf("re-encrypt billing value in %s: %w", table, err)
	}
	return plain, nil
}

// SetBillingNotifier wires the host's localized transactional notification sender.
func (s *BillingService) SetBillingNotifier(send func(context.Context, string, string, string, string) error) {
	s.notifier = send
}

// NewBillingService initializes the billing schema and returns a service.
// Provider credentials cannot be written unless the canonical AES key exists.
func NewBillingService(st *store.Store, encryptionKey []byte) (*BillingService, error) {
	if st == nil || st.UsersDB == nil {
		return nil, errors.New("billing requires the users database")
	}
	if len(encryptionKey) != appcrypto.KeySize {
		return nil, errors.New("billing requires security.encryption_key")
	}
	s := &BillingService{db: st.UsersDB, store: st, key: append([]byte(nil), encryptionKey...), providers: map[string]BillingProvider{}}
	s.refreshPreviousEncryptionKey()
	if err := s.initSchema(context.Background()); err != nil {
		return nil, fmt.Errorf("initialize billing schema: %w", err)
	}
	if err := s.ensureProviderRegistry(context.Background()); err != nil {
		return nil, fmt.Errorf("initialize billing providers: %w", err)
	}
	if err := s.RegisterProvider(newStripeProvider(func(ctx context.Context) (map[string]string, error) { return s.ProviderCredentials(ctx, "stripe") })); err != nil {
		return nil, fmt.Errorf("register Stripe billing provider: %w", err)
	}
	if err := s.RegisterProvider(newPayPalProvider(
		func(ctx context.Context) (map[string]string, error) { return s.ProviderCredentials(ctx, "paypal") },
		func(ctx context.Context) (bool, error) {
			var testMode bool
			queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
			defer cancelQuery()
			err := s.db.QueryRowContext(queryCtx, `SELECT test_mode FROM billing_providers WHERE id='paypal'`).Scan(&testMode)
			return testMode, err
		},
	)); err != nil {
		return nil, fmt.Errorf("register PayPal billing provider: %w", err)
	}
	if err := s.RegisterProvider(newPaddleProvider(
		func(ctx context.Context) (map[string]string, error) { return s.ProviderCredentials(ctx, "paddle") },
		func(ctx context.Context) (bool, error) {
			var testMode bool
			queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
			defer cancelQuery()
			err := s.db.QueryRowContext(queryCtx, `SELECT test_mode FROM billing_providers WHERE id='paddle'`).Scan(&testMode)
			return testMode, err
		},
	)); err != nil {
		return nil, fmt.Errorf("register Paddle billing provider: %w", err)
	}
	return s, nil
}

func (s *BillingService) initSchema(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	queries := []string{
		`CREATE TABLE IF NOT EXISTS billing_accounts (id TEXT PRIMARY KEY, owner_type TEXT NOT NULL, owner_id INTEGER NOT NULL, legal_name TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '', address_json TEXT NOT NULL DEFAULT '{}', currency TEXT NOT NULL DEFAULT 'USD', locale TEXT NOT NULL DEFAULT 'en', tax_id TEXT NOT NULL DEFAULT '', tax_id_verified INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, UNIQUE(owner_type, owner_id))`,
		`CREATE TABLE IF NOT EXISTS billing_plans (id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', currency TEXT NOT NULL, monthly_minor INTEGER NOT NULL DEFAULT 0, yearly_minor INTEGER NOT NULL DEFAULT 0, trial_days INTEGER NOT NULL DEFAULT 0, grace_days INTEGER NOT NULL DEFAULT 7, visibility TEXT NOT NULL DEFAULT 'public', limits_json TEXT NOT NULL DEFAULT '{}', active INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS billing_subscriptions (id TEXT PRIMARY KEY, account_id TEXT NOT NULL, plan_id TEXT NOT NULL, state TEXT NOT NULL, cycle TEXT NOT NULL, currency TEXT NOT NULL, period_start INTEGER NOT NULL, period_end INTEGER NOT NULL, trial_end INTEGER NOT NULL DEFAULT 0, cancel_at_period_end INTEGER NOT NULL DEFAULT 0, cancelled_at INTEGER NOT NULL DEFAULT 0, provider_id TEXT NOT NULL DEFAULT '', provider_reference TEXT NOT NULL DEFAULT '', pending_plan_id TEXT NOT NULL DEFAULT '', pending_change_at INTEGER NOT NULL DEFAULT 0, idempotency_key TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS billing_events (id TEXT PRIMARY KEY, subscription_id TEXT NOT NULL DEFAULT '', account_id TEXT NOT NULL DEFAULT '', event_type TEXT NOT NULL, old_state TEXT NOT NULL DEFAULT '', new_state TEXT NOT NULL DEFAULT '', payload_json TEXT NOT NULL DEFAULT '{}', idempotency_key TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS billing_providers (id TEXT PRIMARY KEY, category TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'UNCONFIGURED', enabled BOOLEAN NOT NULL DEFAULT FALSE, test_mode BOOLEAN NOT NULL DEFAULT TRUE, priority INTEGER NOT NULL DEFAULT 100, credentials_ciphertext TEXT NOT NULL DEFAULT '', settings_json TEXT NOT NULL DEFAULT '{}', last_health_at INTEGER NOT NULL DEFAULT 0, last_error_code TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS billing_payment_methods (id TEXT PRIMARY KEY, account_id TEXT NOT NULL, provider_id TEXT NOT NULL, provider_reference TEXT NOT NULL, method_type TEXT NOT NULL, display_label TEXT NOT NULL DEFAULT '', is_default INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, UNIQUE(provider_id, provider_reference))`,
		`CREATE TABLE IF NOT EXISTS billing_payment_method_setups (id TEXT PRIMARY KEY, account_id TEXT NOT NULL, provider_id TEXT NOT NULL, customer_reference TEXT NOT NULL DEFAULT '', checkout_reference TEXT NOT NULL DEFAULT '', checkout_url TEXT NOT NULL DEFAULT '', setup_intent_reference TEXT NOT NULL DEFAULT '', state TEXT NOT NULL, idempotency_key TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS billing_refunds (id TEXT PRIMARY KEY, invoice_id TEXT NOT NULL, payment_attempt_id TEXT NOT NULL, provider_id TEXT NOT NULL, provider_reference TEXT NOT NULL, amount_minor INTEGER NOT NULL, currency TEXT NOT NULL, reason TEXT NOT NULL, state TEXT NOT NULL, idempotency_key TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS billing_payment_attempts (id TEXT PRIMARY KEY, account_id TEXT NOT NULL, subscription_id TEXT NOT NULL DEFAULT '', invoice_id TEXT NOT NULL DEFAULT '', provider_id TEXT NOT NULL DEFAULT 'manual', provider_reference TEXT NOT NULL DEFAULT '', amount_minor INTEGER NOT NULL, currency TEXT NOT NULL, state TEXT NOT NULL, error_code TEXT NOT NULL DEFAULT '', idempotency_key TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS billing_invoices (id TEXT PRIMARY KEY, account_id TEXT NOT NULL, subscription_id TEXT NOT NULL DEFAULT '', invoice_number TEXT NOT NULL UNIQUE, state TEXT NOT NULL, currency TEXT NOT NULL, subtotal_minor INTEGER NOT NULL, tax_minor INTEGER NOT NULL DEFAULT 0, total_minor INTEGER NOT NULL, paid_minor INTEGER NOT NULL DEFAULT 0, credited_minor INTEGER NOT NULL DEFAULT 0, due_at INTEGER NOT NULL, issued_at INTEGER NOT NULL, snapshot_json TEXT NOT NULL, needs_tax_review INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS billing_invoice_items (id TEXT PRIMARY KEY, invoice_id TEXT NOT NULL, description TEXT NOT NULL, service_type TEXT NOT NULL DEFAULT 'digital_service', quantity INTEGER NOT NULL, unit_minor INTEGER NOT NULL, total_minor INTEGER NOT NULL, tax_rate_bps INTEGER NOT NULL DEFAULT 0, tax_minor INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE IF NOT EXISTS billing_credit_notes (id TEXT PRIMARY KEY, invoice_id TEXT NOT NULL, credit_number TEXT NOT NULL UNIQUE, amount_minor INTEGER NOT NULL, currency TEXT NOT NULL, reason TEXT NOT NULL, state TEXT NOT NULL, created_by TEXT NOT NULL, idempotency_key TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS billing_sequences (prefix TEXT PRIMARY KEY, next_number INTEGER NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS billing_usage_meters (id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', meter_type TEXT NOT NULL, reset_policy TEXT NOT NULL, enforcement TEXT NOT NULL, unit_minor INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS billing_usage_records (id TEXT PRIMARY KEY, account_id TEXT NOT NULL, meter_id TEXT NOT NULL, value_micros INTEGER NOT NULL, period_start INTEGER NOT NULL, period_end INTEGER NOT NULL, state TEXT NOT NULL DEFAULT 'included', dimensions_json TEXT NOT NULL DEFAULT '{}', idempotency_key TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS billing_tax_rates (id TEXT PRIMARY KEY, country TEXT NOT NULL, region TEXT NOT NULL DEFAULT '', service_type TEXT NOT NULL, rate_bps INTEGER NOT NULL, reverse_charge INTEGER NOT NULL DEFAULT 0, valid_from INTEGER NOT NULL, valid_until INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1, UNIQUE(country, region, service_type, valid_from))`,
		`CREATE TABLE IF NOT EXISTS billing_tax_records (id TEXT PRIMARY KEY, invoice_id TEXT NOT NULL, country TEXT NOT NULL, region TEXT NOT NULL DEFAULT '', service_type TEXT NOT NULL, rate_bps INTEGER NOT NULL, taxable_minor INTEGER NOT NULL, tax_minor INTEGER NOT NULL, tax_id TEXT NOT NULL DEFAULT '', reverse_charge INTEGER NOT NULL DEFAULT 0, rule_snapshot TEXT NOT NULL, created_at INTEGER NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS billing_tax_provider_credentials (provider_id TEXT PRIMARY KEY, credentials_ciphertext TEXT NOT NULL, updated_at INTEGER NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS billing_settings (setting_key TEXT PRIMARY KEY, integer_value INTEGER NOT NULL, updated_at INTEGER NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS billing_notification_events (id TEXT PRIMARY KEY, account_id TEXT NOT NULL, event_type TEXT NOT NULL, reference TEXT NOT NULL DEFAULT '', idempotency_key TEXT NOT NULL UNIQUE, state TEXT NOT NULL DEFAULT 'PENDING', attempts INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, delivered_at INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE IF NOT EXISTS billing_usage_snapshots (id TEXT PRIMARY KEY, account_id TEXT NOT NULL, meter_id TEXT NOT NULL, period_kind TEXT NOT NULL, period_start INTEGER NOT NULL, period_end INTEGER NOT NULL, value_micros INTEGER NOT NULL, created_at INTEGER NOT NULL, idempotency_key TEXT NOT NULL UNIQUE)`,
		`CREATE TABLE IF NOT EXISTS billing_webhook_events (id TEXT PRIMARY KEY, provider_id TEXT NOT NULL, provider_event_id TEXT NOT NULL, event_type TEXT NOT NULL, payload_ciphertext TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'RECEIVED', attempts INTEGER NOT NULL DEFAULT 0, last_error_code TEXT NOT NULL DEFAULT '', received_at INTEGER NOT NULL, processed_at INTEGER NOT NULL DEFAULT 0, UNIQUE(provider_id, provider_event_id))`,
		`CREATE TABLE IF NOT EXISTS billing_audit_log (id TEXT PRIMARY KEY, actor_type TEXT NOT NULL, actor_id TEXT NOT NULL DEFAULT '', action TEXT NOT NULL, target_type TEXT NOT NULL, target_id TEXT NOT NULL, provider_id TEXT NOT NULL DEFAULT '', result TEXT NOT NULL, result_code TEXT NOT NULL DEFAULT '', ip_address TEXT NOT NULL DEFAULT '', correlation_id TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL)`,
	}
	for _, query := range queries {
		if _, err := s.writeExecContextWithTimeout(ctx, 5*time.Minute, query); err != nil {
			return err
		}
	}
	if _, err := s.writeExecContextWithTimeout(ctx, 5*time.Minute, `INSERT INTO billing_settings(setting_key,integer_value,updated_at) VALUES('default_tax_rate_bps',0,?) ON CONFLICT(setting_key) DO NOTHING`, nowUnix()); err != nil {
		return err
	}
	if _, err := s.store.ExecSchemaStatement(ctx, s.db, `CREATE UNIQUE INDEX IF NOT EXISTS billing_credit_notes_idempotency_idx ON billing_credit_notes(idempotency_key)`); err != nil {
		return err
	}
	return nil
}

// BuiltInProviders returns the provider catalog derived from IDEA.md. External
// processors remain disabled; manual invoicing is always available.
func BuiltInProviders() []BillingProviderInfo {
	items := []BillingProviderInfo{
		{ID: "stripe", Name: "Stripe", Category: "global_processor", State: "UNCONFIGURED", TestMode: true, Priority: 10, Capabilities: BillingCapabilities{Checkout: true, Recurring: true, Refund: true, PaymentMethods: true}},
		{ID: "paddle", Name: "Paddle", Category: "merchant_of_record", State: "UNCONFIGURED", TestMode: true, Priority: 20, Capabilities: BillingCapabilities{Checkout: true}},
		{ID: "paypal", Name: "PayPal", Category: "global_processor", State: "UNCONFIGURED", TestMode: true, Priority: 30, Capabilities: BillingCapabilities{Checkout: true, Refund: true}},
		{ID: "manual", Name: "Manual invoice", Category: "offline", State: "ACTIVE", Enabled: true, TestMode: true, Priority: 100},
	}
	return items
}

func (s *BillingService) ensureProviderRegistry(ctx context.Context) error {
	now := time.Now().UTC().Unix()
	for _, p := range BuiltInProviders() {
		if _, err := s.writeExecContext(ctx, `INSERT INTO billing_providers(id,category,state,enabled,test_mode,priority,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING`, p.ID, p.Category, p.State, p.Enabled, p.TestMode, p.Priority, now, now); err != nil {
			return err
		}
	}
	return nil
}

func billingID() (string, error) {
	var bytes [16]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes[:]), nil
}

func nowUnix() int64 { return time.Now().UTC().Unix() }

func validBillingCurrency(value string) bool { return billingCurrencyPattern.MatchString(value) }

// BillingPlan is an operator-defined price and allowance schedule.
type BillingPlan struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Currency    string          `json:"currency"`
	Monthly     int64           `json:"monthly_minor"`
	Yearly      int64           `json:"yearly_minor"`
	TrialDays   int             `json:"trial_days"`
	GraceDays   int             `json:"grace_days"`
	Visibility  string          `json:"visibility"`
	Limits      json.RawMessage `json:"limits"`
	Active      bool            `json:"active"`
}

// CreatePlan stores an operator-authored plan with integer minor-unit prices.
func (s *BillingService) CreatePlan(ctx context.Context, p BillingPlan) (BillingPlan, error) {
	p.ID = strings.TrimSpace(p.ID)
	p.Name = strings.TrimSpace(p.Name)
	p.Currency = strings.ToUpper(strings.TrimSpace(p.Currency))
	if p.ID == "" {
		id, err := billingID()
		if err != nil {
			return p, err
		}
		p.ID = id
	}
	if p.Name == "" || len(p.Name) > 120 || !validBillingCurrency(p.Currency) || p.Monthly < 0 || p.Yearly < 0 || p.TrialDays < 0 || p.TrialDays > 365 || p.GraceDays < 0 || p.GraceDays > 90 {
		return p, ErrBillingInvalid
	}
	if p.Visibility == "" {
		p.Visibility = "public"
	}
	if p.Visibility != "public" && p.Visibility != "authenticated" && p.Visibility != "hidden" {
		return p, ErrBillingInvalid
	}
	if len(p.Limits) == 0 {
		p.Limits = json.RawMessage(`{}`)
	}
	var limits any
	if json.Unmarshal(p.Limits, &limits) != nil {
		return p, ErrBillingInvalid
	}
	now := nowUnix()
	_, err := s.writeExecContext(ctx, `INSERT INTO billing_plans(id,name,description,currency,monthly_minor,yearly_minor,trial_days,grace_days,visibility,limits_json,active,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`, p.ID, p.Name, p.Description, p.Currency, p.Monthly, p.Yearly, p.TrialDays, p.GraceDays, p.Visibility, string(p.Limits), p.Active, now, now)
	if err != nil {
		return p, err
	}
	return p, nil
}

// ListPlans returns active plans for customers or all plans for administrators.
func (s *BillingService) ListPlans(ctx context.Context, includeInactive bool) ([]BillingPlan, error) {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	query := `SELECT id,name,description,currency,monthly_minor,yearly_minor,trial_days,grace_days,visibility,limits_json,active FROM billing_plans`
	if !includeInactive {
		query += ` WHERE active=1 AND visibility IN ('public','authenticated')`
	}
	query += ` ORDER BY name,id`
	rows, err := s.db.QueryContext(queryCtx, query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	plans := make([]BillingPlan, 0)
	for rows.Next() {
		var p BillingPlan
		var limits string
		if err := rows.Scan(&p.ID, &p.Name, &p.Description, &p.Currency, &p.Monthly, &p.Yearly, &p.TrialDays, &p.GraceDays, &p.Visibility, &limits, &p.Active); err != nil {
			return nil, err
		}
		p.Limits = json.RawMessage(limits)
		plans = append(plans, p)
	}
	return plans, rows.Err()
}

// BillingAccount identifies the user or organization responsible for billing.
type BillingAccount struct {
	ID            string         `json:"id"`
	OwnerType     string         `json:"owner_type"`
	OwnerID       int64          `json:"owner_id"`
	Name          string         `json:"legal_name"`
	Email         string         `json:"email"`
	Address       BillingAddress `json:"address"`
	AddressJSON   string         `json:"-"`
	Currency      string         `json:"currency"`
	Locale        string         `json:"locale"`
	TaxID         string         `json:"tax_id,omitempty"`
	TaxIDVerified bool           `json:"tax_id_verified"`
	CreatedAt     int64          `json:"created_at"`
	UpdatedAt     int64          `json:"updated_at"`
}

type BillingAddress struct {
	Line1      string `json:"line1"`
	Line2      string `json:"line2,omitempty"`
	City       string `json:"city"`
	Region     string `json:"region"`
	PostalCode string `json:"postal_code"`
	Country    string `json:"country"`
}

// EnsureAccount creates or returns an account bound to an existing user/org.
func (s *BillingService) EnsureAccount(ctx context.Context, ownerType string, ownerID int64, name, email, currency string) (BillingAccount, error) {
	ownerType = strings.ToLower(strings.TrimSpace(ownerType))
	currency = strings.ToUpper(strings.TrimSpace(currency))
	if (ownerType != "user" && ownerType != "org") || ownerID < 1 || !validBillingCurrency(currency) {
		return BillingAccount{}, ErrBillingInvalid
	}
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	account, err := scanBillingAccount(s.db.QueryRowContext(queryCtx, `SELECT id,owner_type,owner_id,legal_name,email,address_json,currency,locale,tax_id,tax_id_verified,created_at,updated_at FROM billing_accounts WHERE owner_type=? AND owner_id=?`, ownerType, ownerID))
	cancelQuery()
	if err == nil {
		return account, nil
	}
	if err != sql.ErrNoRows {
		return BillingAccount{}, err
	}
	id, err := billingID()
	if err != nil {
		return BillingAccount{}, err
	}
	now := nowUnix()
	_, err = s.writeExecContext(ctx, `INSERT INTO billing_accounts(id,owner_type,owner_id,legal_name,email,currency,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)`, id, ownerType, ownerID, name, email, currency, now, now)
	if err != nil {
		if account, rereadErr := s.readBillingAccount(ctx, ownerType, ownerID); rereadErr == nil {
			return account, nil
		}
		return BillingAccount{}, err
	}
	return BillingAccount{ID: id, OwnerType: ownerType, OwnerID: ownerID, Name: name, Email: email, Address: BillingAddress{}, AddressJSON: "{}", Currency: currency, Locale: "en", CreatedAt: now, UpdatedAt: now}, nil
}

func (s *BillingService) readBillingAccount(ctx context.Context, ownerType string, ownerID int64) (BillingAccount, error) {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	a, err := scanBillingAccount(s.db.QueryRowContext(queryCtx, `SELECT id,owner_type,owner_id,legal_name,email,address_json,currency,locale,tax_id,tax_id_verified,created_at,updated_at FROM billing_accounts WHERE owner_type=? AND owner_id=?`, ownerType, ownerID))
	if err == sql.ErrNoRows {
		return a, ErrBillingNotFound
	}
	return a, err
}

type billingRowScanner interface{ Scan(...any) error }

func scanBillingAccount(row billingRowScanner) (BillingAccount, error) {
	var account BillingAccount
	err := row.Scan(&account.ID, &account.OwnerType, &account.OwnerID, &account.Name, &account.Email, &account.AddressJSON, &account.Currency, &account.Locale, &account.TaxID, &account.TaxIDVerified, &account.CreatedAt, &account.UpdatedAt)
	if err != nil {
		return account, err
	}
	if account.AddressJSON == "" {
		account.AddressJSON = "{}"
	}
	if err := json.Unmarshal([]byte(account.AddressJSON), &account.Address); err != nil {
		return account, err
	}
	return account, nil
}

// BillingSubscription is a persisted state-machine record.
type BillingSubscription struct {
	ID                string `json:"id"`
	AccountID         string `json:"account_id"`
	PlanID            string `json:"plan_id"`
	State             string `json:"state"`
	Cycle             string `json:"cycle"`
	Currency          string `json:"currency"`
	PeriodStart       int64  `json:"period_start"`
	PeriodEnd         int64  `json:"period_end"`
	TrialEnd          int64  `json:"trial_end"`
	CancelAtPeriodEnd bool   `json:"cancel_at_period_end"`
	PendingPlanID     string `json:"pending_plan_id,omitempty"`
	PendingChangeAt   int64  `json:"pending_change_at,omitempty"`
}

var billingSubscriptionTransitions = map[string]map[string]bool{
	"PENDING_ACTIVATION": {"TRIALING": true, "ACTIVE": true, "PAST_DUE": true, "CANCELLED": true, "EXPIRED": true},
	"TRIALING":           {"ACTIVE": true, "CANCELLED": true, "EXPIRED": true},
	"ACTIVE":             {"PAST_DUE": true, "PAUSED": true, "CANCELLED": true},
	"PAST_DUE":           {"ACTIVE": true, "EXPIRED": true, "CANCELLED": true},
	"PAUSED":             {"ACTIVE": true, "CANCELLED": true, "EXPIRED": true},
	"CANCELLED":          {"EXPIRED": true},
}

// TransitionSubscription validates and persists exactly one legal state change.
func (s *BillingService) TransitionSubscription(ctx context.Context, id, next, event, idem string) error {
	id = strings.TrimSpace(id)
	next = strings.ToUpper(strings.TrimSpace(next))
	event = strings.TrimSpace(event)
	idem = strings.TrimSpace(idem)
	if id == "" || event == "" || idem == "" {
		return ErrBillingInvalid
	}
	return s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		var accountID, old string
		if err := tx.QueryRowContext(ctx, `SELECT account_id,state FROM billing_subscriptions WHERE id=?`, id).Scan(&accountID, &old); err == sql.ErrNoRows {
			return ErrBillingNotFound
		} else if err != nil {
			return err
		}
		if old == next {
			var existing int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM billing_events WHERE idempotency_key=? AND subscription_id=?`, idem, id).Scan(&existing); err != nil {
				return err
			}
			if existing == 1 {
				return nil
			}
			return ErrBillingConflict
		}
		if !billingSubscriptionTransitions[old][next] {
			return ErrBillingConflict
		}
		now := nowUnix()
		res, err := tx.ExecContext(ctx, `UPDATE billing_subscriptions SET state=?,updated_at=? WHERE id=? AND state=?`, next, now, id, old)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrBillingConflict
		}
		payload, _ := json.Marshal(map[string]string{"event": event})
		eventID, err := billingID()
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO billing_events(id,subscription_id,account_id,event_type,old_state,new_state,payload_json,idempotency_key,created_at) VALUES(?,?,?,?,?,?,?,?,?)`, eventID, id, accountID, event, old, next, string(payload), idem, now); err != nil {
			return err
		}
		return s.auditTx(ctx, tx, "system", "", "subscription.state_changed", "subscription", id, "", "success", "", "", idem)
	})
}

// BillingInvoiceItem defines a quantity and unit amount in minor units.
type BillingInvoiceItem struct {
	Description string `json:"description"`
	ServiceType string `json:"service_type"`
	Quantity    int64  `json:"quantity"`
	UnitMinor   int64  `json:"unit_minor"`
	TaxRateBPS  int64  `json:"tax_rate_bps"`
}

// BillingInvoice is an immutable issued invoice snapshot.
type BillingInvoice struct {
	ID                    string               `json:"id"`
	AccountID             string               `json:"account_id"`
	SubscriptionID        string               `json:"subscription_id,omitempty"`
	Number                string               `json:"invoice_number"`
	State                 string               `json:"state"`
	Currency              string               `json:"currency"`
	SubtotalMinor         int64                `json:"subtotal_minor"`
	TaxMinor              int64                `json:"tax_minor"`
	TotalMinor            int64                `json:"total_minor"`
	PaidMinor             int64                `json:"paid_minor"`
	CreditedMinor         int64                `json:"credited_minor"`
	DueAt                 int64                `json:"due_at"`
	IssuedAt              int64                `json:"issued_at"`
	BillingAddress        BillingAddress       `json:"billing_address"`
	TaxIDSnapshot         string               `json:"tax_id_snapshot,omitempty"`
	TaxIDVerifiedSnapshot bool                 `json:"tax_id_verified_snapshot"`
	NeedsTaxReview        bool                 `json:"needs_tax_review"`
	TaxRecords            []BillingTaxRecord   `json:"tax_records"`
	Items                 []BillingInvoiceItem `json:"items"`
}

type BillingTaxRecord struct {
	Country       string          `json:"country"`
	Region        string          `json:"region,omitempty"`
	ServiceType   string          `json:"service_type"`
	RateBPS       int64           `json:"rate_bps"`
	TaxableMinor  int64           `json:"taxable_minor"`
	TaxMinor      int64           `json:"tax_minor"`
	TaxID         string          `json:"tax_id,omitempty"`
	ReverseCharge bool            `json:"reverse_charge"`
	RuleSnapshot  json.RawMessage `json:"rule_snapshot"`
}

func billingTaxAmount(taxable, rateBPS int64) int64 {
	return taxable/10000*rateBPS + taxable%10000*rateBPS/10000
}

// CreateInvoice validates and atomically issues an immutable invoice.
func (s *BillingService) CreateInvoice(ctx context.Context, accountID, subscriptionID, prefix, currency string, dueAt int64, items []BillingInvoiceItem, actorType, actorID string) (BillingInvoice, error) {
	accountID = strings.TrimSpace(accountID)
	prefix = strings.TrimSpace(prefix)
	currency = strings.ToUpper(strings.TrimSpace(currency))
	if accountID == "" || prefix == "" || len(prefix) > 20 || !validBillingCurrency(currency) || dueAt < nowUnix() || len(items) == 0 || len(items) > 100 {
		return BillingInvoice{}, ErrBillingInvalid
	}
	var subtotal int64
	for i := range items {
		items[i].Description = strings.TrimSpace(items[i].Description)
		items[i].ServiceType = strings.ToLower(strings.TrimSpace(items[i].ServiceType))
		if items[i].ServiceType == "" {
			items[i].ServiceType = "digital_service"
		}
		item := items[i]
		if item.Description == "" || len(item.Description) > 500 || item.Quantity < 1 || item.Quantity > 1000000 || item.UnitMinor < 0 || len(item.ServiceType) > 80 {
			return BillingInvoice{}, ErrBillingInvalid
		}
		if item.UnitMinor > 0 && item.Quantity > math.MaxInt64/item.UnitMinor {
			return BillingInvoice{}, ErrBillingInvalid
		}
		line := item.UnitMinor * item.Quantity
		if subtotal > math.MaxInt64-line {
			return BillingInvoice{}, ErrBillingInvalid
		}
		subtotal += line
	}
	now := nowUnix()
	var inv BillingInvoice
	var err error
	err = s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		var accountCurrency, addressJSON, taxID string
		var taxIDVerified bool
		if err := tx.QueryRowContext(ctx, `SELECT currency,address_json,tax_id,tax_id_verified FROM billing_accounts WHERE id=?`, accountID).Scan(&accountCurrency, &addressJSON, &taxID, &taxIDVerified); err == sql.ErrNoRows {
			return ErrBillingNotFound
		} else if err != nil {
			return err
		}
		if strings.ToUpper(accountCurrency) != currency {
			return ErrBillingInvalid
		}
		var address BillingAddress
		if err := json.Unmarshal([]byte(addressJSON), &address); err != nil {
			return ErrBillingInvalid
		}
		var tax int64
		taxReview := address.Country == ""
		taxRecords := make([]BillingTaxRecord, 0, len(items))
		for i := range items {
			item := &items[i]
			line := item.UnitMinor * item.Quantity
			var rate int64
			var reverse bool
			var ruleID string
			if address.Country != "" {
				var err error
				rate, reverse, ruleID, taxReview, err = lookupBillingTaxRule(ctx, tx, address.Country, address.Region, item.ServiceType, now)
				if err != nil {
					return err
				}
			} else {
				taxReview = true
			}
			lineTax := int64(0)
			if !taxIDVerified || taxID == "" || !reverse {
				lineTax = billingTaxAmount(line, rate)
			}
			if tax > math.MaxInt64-lineTax {
				return ErrBillingInvalid
			}
			tax += lineTax
			item.TaxRateBPS = rate
			ruleSnapshot, _ := json.Marshal(map[string]any{"rule_id": ruleID, "country": address.Country, "region": address.Region, "service_type": item.ServiceType, "rate_bps": rate, "tax_id_verified": taxIDVerified, "reverse_charge": reverse})
			taxRecords = append(taxRecords, BillingTaxRecord{Country: address.Country, Region: address.Region, ServiceType: item.ServiceType, RateBPS: rate, TaxableMinor: line, TaxMinor: lineTax, TaxID: taxID, ReverseCharge: taxIDVerified && taxID != "" && reverse, RuleSnapshot: ruleSnapshot})
		}
		if subtotal > math.MaxInt64-tax {
			return ErrBillingInvalid
		}
		if subscriptionID != "" {
			var ownerAccount string
			if err := tx.QueryRowContext(ctx, `SELECT account_id FROM billing_subscriptions WHERE id=?`, subscriptionID).Scan(&ownerAccount); err == sql.ErrNoRows {
				return ErrBillingNotFound
			} else if err != nil {
				return err
			}
			if ownerAccount != accountID {
				return ErrBillingInvalid
			}
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO billing_sequences(prefix,next_number) VALUES(?,0) ON CONFLICT(prefix) DO NOTHING`, prefix); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE billing_sequences SET next_number=next_number+1 WHERE prefix=?`, prefix); err != nil {
			return err
		}
		var number int64
		if err = tx.QueryRowContext(ctx, `SELECT next_number FROM billing_sequences WHERE prefix=?`, prefix).Scan(&number); err != nil {
			return err
		}
		id, err := billingID()
		if err != nil {
			return err
		}
		inv = BillingInvoice{ID: id, AccountID: accountID, SubscriptionID: subscriptionID, Number: fmt.Sprintf("%s%06d", prefix, number), State: "ISSUED", Currency: currency, SubtotalMinor: subtotal, TaxMinor: tax, TotalMinor: subtotal + tax, DueAt: dueAt, IssuedAt: now, BillingAddress: address, TaxIDSnapshot: taxID, TaxIDVerifiedSnapshot: taxIDVerified, NeedsTaxReview: taxReview, TaxRecords: taxRecords, Items: items}
		snapshot, _ := json.Marshal(inv)
		if _, err = tx.ExecContext(ctx, `INSERT INTO billing_invoices(id,account_id,subscription_id,invoice_number,state,currency,subtotal_minor,tax_minor,total_minor,paid_minor,credited_minor,due_at,issued_at,snapshot_json,needs_tax_review,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, inv.ID, inv.AccountID, inv.SubscriptionID, inv.Number, inv.State, inv.Currency, inv.SubtotalMinor, inv.TaxMinor, inv.TotalMinor, 0, 0, inv.DueAt, inv.IssuedAt, string(snapshot), inv.NeedsTaxReview, now); err != nil {
			return err
		}
		for i, item := range items {
			line := item.UnitMinor * item.Quantity
			record := taxRecords[i]
			lineTax := record.TaxMinor
			itemID, e := billingID()
			if e != nil {
				return e
			}
			if _, err = tx.ExecContext(ctx, `INSERT INTO billing_invoice_items(id,invoice_id,description,service_type,quantity,unit_minor,total_minor,tax_rate_bps,tax_minor) VALUES(?,?,?,?,?,?,?,?,?)`, itemID, inv.ID, item.Description, item.ServiceType, item.Quantity, item.UnitMinor, line, item.TaxRateBPS, lineTax); err != nil {
				return err
			}
			if _, err = tx.ExecContext(ctx, `INSERT INTO billing_tax_records(id,invoice_id,country,region,service_type,rate_bps,taxable_minor,tax_minor,tax_id,reverse_charge,rule_snapshot,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, itemID, inv.ID, record.Country, record.Region, record.ServiceType, record.RateBPS, record.TaxableMinor, record.TaxMinor, record.TaxID, record.ReverseCharge, string(record.RuleSnapshot), now); err != nil {
				return err
			}
		}
		if err = s.auditTx(ctx, tx, actorType, actorID, "invoice.issued", "invoice", inv.ID, "", "success", "", "", inv.Number); err != nil {
			return err
		}
		return nil
	})
	return inv, err
}

// RecordManualPayment records a manual payment without storing payment data.
func (s *BillingService) RecordManualPayment(ctx context.Context, invoiceID string, amount int64, currency, reference, actorType, actorID, ip string) error {
	if invoiceID == "" || amount < 1 || !validBillingCurrency(strings.ToUpper(currency)) || strings.TrimSpace(reference) == "" || len(reference) > 200 {
		return ErrBillingInvalid
	}
	return s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		var err error
		idem := "manual:" + invoiceID + ":" + strings.TrimSpace(reference)
		var existingInvoice, existingCurrency string
		var existingAmount int64
		err = tx.QueryRowContext(ctx, `SELECT invoice_id,currency,amount_minor FROM billing_payment_attempts WHERE idempotency_key=?`, idem).Scan(&existingInvoice, &existingCurrency, &existingAmount)
		if err == nil {
			if existingInvoice == invoiceID && existingCurrency == strings.ToUpper(strings.TrimSpace(currency)) && existingAmount == amount {
				return nil
			}
			return ErrBillingConflict
		}
		if err != sql.ErrNoRows {
			return err
		}
		var accountID, invoiceCurrency, state, subscriptionID string
		var total, paid, credited int64
		if err = tx.QueryRowContext(ctx, `SELECT account_id,currency,state,total_minor,paid_minor,credited_minor,subscription_id FROM billing_invoices WHERE id=?`, invoiceID).Scan(&accountID, &invoiceCurrency, &state, &total, &paid, &credited, &subscriptionID); err == sql.ErrNoRows {
			return ErrBillingNotFound
		} else if err != nil {
			return err
		}
		currency = strings.ToUpper(strings.TrimSpace(currency))
		if currency != invoiceCurrency || (state != "ISSUED" && state != "DUE" && state != "OVERDUE" && state != "PARTIAL" && state != "PARTIALLY_CREDITED") || amount > total-paid-credited {
			return ErrBillingConflict
		}
		id, err := billingID()
		if err != nil {
			return err
		}
		key := idem
		now := nowUnix()
		nextPaid := paid + amount
		nextState := "PARTIAL"
		if nextPaid+credited == total {
			nextState = "PAID"
		} else if credited > 0 {
			nextState = "PARTIALLY_CREDITED"
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO billing_payment_attempts(id,account_id,invoice_id,provider_id,provider_reference,amount_minor,currency,state,idempotency_key,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, accountID, invoiceID, "manual", reference, amount, currency, "SUCCEEDED", key, now, now); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE billing_invoices SET state=?,paid_minor=? WHERE id=? AND paid_minor=?`, nextState, nextPaid, invoiceID, paid); err != nil {
			return err
		}
		if err = s.auditTx(ctx, tx, actorType, actorID, "payment.manual_recorded", "invoice", invoiceID, "manual", "success", "", ip, key); err != nil {
			return err
		}
		if nextState == "PAID" && subscriptionID != "" {
			result, err := tx.ExecContext(ctx, `UPDATE billing_subscriptions SET state='ACTIVE',updated_at=? WHERE id=? AND state='PENDING_ACTIVATION'`, now, subscriptionID)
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
				if _, err := tx.ExecContext(ctx, `INSERT INTO billing_events(id,subscription_id,account_id,event_type,old_state,new_state,payload_json,idempotency_key,created_at) VALUES(?,?,?,?,?,?,?,?,?)`, eventID, subscriptionID, accountID, "payment_activated_subscription", "PENDING_ACTIVATION", "ACTIVE", "{}", key, now); err != nil {
					return err
				}
				if err := s.auditTx(ctx, tx, actorType, actorID, "subscription.activated", "subscription", subscriptionID, "manual", "success", "", ip, key); err != nil {
					return err
				}
			}
			if err := s.advanceSubscriptionPeriodTx(ctx, tx, subscriptionID, invoiceID, now); err != nil {
				return err
			}
		}
		return nil
	})
}

// ListProviders returns metadata only; encrypted credentials are never exposed.
func (s *BillingService) ListProviders(ctx context.Context) ([]BillingProviderInfo, error) {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	rows, err := s.db.QueryContext(queryCtx, `SELECT id,category,state,enabled,test_mode,priority FROM billing_providers ORDER BY priority,id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	names := map[string]string{}
	caps := map[string]BillingCapabilities{}
	for _, p := range BuiltInProviders() {
		names[p.ID] = p.Name
		caps[p.ID] = p.Capabilities
	}
	list := make([]BillingProviderInfo, 0)
	for rows.Next() {
		var p BillingProviderInfo
		if err := rows.Scan(&p.ID, &p.Category, &p.State, &p.Enabled, &p.TestMode, &p.Priority); err != nil {
			return nil, err
		}
		p.Name = names[p.ID]
		p.Capabilities = caps[p.ID]
		list = append(list, p)
	}
	return list, rows.Err()
}

// SaveProviderCredentials encrypts and stores credentials without ever
// returning or logging plaintext. Saving credentials leaves the provider off.
func (s *BillingService) SaveProviderCredentials(ctx context.Context, id string, credentials map[string]string, actorType, actorID, ip string) error {
	id = strings.ToLower(strings.TrimSpace(id))
	if !billingIdentifier.MatchString(id) || id == "manual" || len(credentials) == 0 {
		return ErrBillingInvalid
	}
	allowed := map[string]bool{}
	switch id {
	case "stripe":
		allowed["api_key"], allowed["webhook_secret"] = true, true
	case "paypal":
		allowed["client_id"], allowed["client_secret"], allowed["webhook_id"] = true, true, true
	case "paddle":
		allowed["api_key"], allowed["webhook_secret"], allowed["checkout_domain"] = true, true, true
		queryCtx, cancelQuery := context.WithTimeout(ctx, 60*time.Second)
		defer cancelQuery()
		rows, err := s.db.QueryContext(queryCtx, `SELECT id FROM billing_plans`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var planID string
			if err := rows.Scan(&planID); err != nil {
				return errors.Join(err, rows.Close())
			}
			allowed["price_id_"+planID] = true
		}
		if err := rows.Err(); err != nil {
			return errors.Join(err, rows.Close())
		}
		if err := rows.Close(); err != nil {
			return err
		}
	default:
		return ErrBillingNotFound
	}
	for key, value := range credentials {
		if !allowed[key] || !billingIdentifier.MatchString(strings.ToLower(key)) || strings.TrimSpace(value) == "" || len(value) > 4096 {
			return ErrBillingInvalid
		}
	}
	required := map[string][]string{"stripe": {"api_key", "webhook_secret"}, "paypal": {"client_id", "client_secret", "webhook_id"}, "paddle": {"api_key", "webhook_secret", "checkout_domain"}}[id]
	for _, key := range required {
		if strings.TrimSpace(credentials[key]) == "" {
			return ErrBillingInvalid
		}
	}
	if id == "paddle" && !validProviderDomain(credentials["checkout_domain"]) {
		return ErrBillingInvalid
	}
	plain, err := json.Marshal(credentials)
	if err != nil {
		return err
	}
	ciphertext, err := appcrypto.EncryptGCM(s.encryptionKeySnapshot(), plain)
	if err != nil {
		return err
	}
	result, err := s.writeExecContext(ctx, `UPDATE billing_providers SET credentials_ciphertext=?,state='TESTING',enabled=?,updated_at=? WHERE id=?`, ciphertext, false, nowUnix(), id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return ErrBillingNotFound
	}
	return s.audit(ctx, actorType, actorID, "provider.credentials_saved", "provider", id, id, "success", "", ip, "")
}

func validProviderDomain(raw string) bool {
	value := strings.ToLower(strings.TrimSpace(raw))
	if len(value) < 3 || len(value) > 253 || strings.ContainsAny(value, ":/@?#\\ ") || strings.HasPrefix(value, ".") || strings.HasSuffix(value, ".") || strings.Contains(value, "..") {
		return false
	}
	for _, r := range value {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '.' && r != '-' {
			return false
		}
	}
	return strings.Contains(value, ".")
}

// ProviderCredentials returns decrypted credentials only to a provider adapter.
func (s *BillingService) ProviderCredentials(ctx context.Context, id string) (map[string]string, error) {
	var encrypted string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	if err := s.db.QueryRowContext(queryCtx, `SELECT credentials_ciphertext FROM billing_providers WHERE id=?`, id).Scan(&encrypted); err == sql.ErrNoRows {
		return nil, ErrBillingNotFound
	} else if err != nil {
		return nil, err
	}
	if encrypted == "" {
		return nil, ErrBillingInvalid
	}
	plain, err := s.decryptStoredBillingValue(ctx, "billing_providers", "credentials_ciphertext", id, encrypted)
	if err != nil {
		return nil, err
	}
	var credentials map[string]string
	if err = json.Unmarshal(plain, &credentials); err != nil {
		return nil, err
	}
	return credentials, nil
}

// ConfigureProvider enables only a credentialed provider following a
// successful adapter validation, and stores an administrator-defined order.
func (s *BillingService) ConfigureProvider(ctx context.Context, id string, enabled, testMode bool, priority int, actorType, actorID, ip string) error {
	id = strings.ToLower(strings.TrimSpace(id))
	if !billingIdentifier.MatchString(id) || id == "manual" || priority < 1 || priority > 10000 {
		return ErrBillingInvalid
	}
	if enabled {
		credentials, err := s.ProviderCredentials(ctx, id)
		if err != nil {
			return err
		}
		adapter, ok := s.providers[id]
		if !ok {
			return ErrBillingUnsupported
		}
		if err := adapter.ValidateCredentials(ctx, credentials, testMode); err != nil {
			return err
		}
	}
	state := "DISABLED"
	if enabled {
		state = "ACTIVE"
	}
	if testMode && enabled {
		state = "TESTING"
	}
	result, err := s.writeExecContext(ctx, `UPDATE billing_providers SET enabled=?,test_mode=?,priority=?,state=?,updated_at=? WHERE id=?`, enabled, testMode, priority, state, nowUnix(), id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return ErrBillingNotFound
	}
	action := "provider.disabled"
	if enabled {
		action = "provider.enabled"
	}
	return s.audit(ctx, actorType, actorID, action, "provider", id, id, "success", "", ip, "")
}

// RegisterProvider adds an adapter to the in-process registry. It does not
// enable it or persist credentials.
func (s *BillingService) RegisterProvider(p BillingProvider) error {
	if p == nil || !billingIdentifier.MatchString(p.ID()) || p.ID() == "manual" {
		return ErrBillingInvalid
	}
	s.providers[p.ID()] = p
	return nil
}

// TestProvider validates saved credentials without enabling the provider.
func (s *BillingService) TestProvider(ctx context.Context, id, actorType, actorID, ip string) error {
	id = strings.ToLower(strings.TrimSpace(id))
	adapter, ok := s.providers[id]
	if !ok {
		return ErrBillingUnsupported
	}
	credentials, err := s.ProviderCredentials(ctx, id)
	if err != nil {
		return err
	}
	var testMode bool
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	if err := s.db.QueryRowContext(queryCtx, `SELECT test_mode FROM billing_providers WHERE id=?`, id).Scan(&testMode); err != nil {
		cancelQuery()
		return err
	}
	cancelQuery()
	if err := adapter.ValidateCredentials(ctx, credentials, testMode); err != nil {
		_, _ = s.writeExecContext(ctx, `UPDATE billing_providers SET state='FAILED',last_health_at=?,last_error_code='CREDENTIAL_VALIDATION_FAILED',updated_at=? WHERE id=?`, nowUnix(), nowUnix(), id)
		_ = s.audit(ctx, actorType, actorID, "provider.test", "provider", id, id, "failed", "CREDENTIAL_VALIDATION_FAILED", ip, "")
		return ErrBillingProvider
	}
	if _, err := s.writeExecContext(ctx, `UPDATE billing_providers SET state='DISABLED',last_health_at=?,last_error_code='',updated_at=? WHERE id=? AND enabled=?`, nowUnix(), nowUnix(), id, false); err != nil {
		return err
	}
	return s.audit(ctx, actorType, actorID, "provider.test", "provider", id, id, "success", "", ip, "")
}

// AddUsage appends one idempotent usage observation in fixed micro-units.
func (s *BillingService) AddUsage(ctx context.Context, accountID, meterID string, valueMicros, periodStart, periodEnd int64, dimensions map[string]string, idem string) error {
	if accountID == "" || meterID == "" || valueMicros < 0 || periodStart < 1 || periodEnd <= periodStart || idem == "" || len(dimensions) > 32 {
		return ErrBillingInvalid
	}
	var active int
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	if err := s.db.QueryRowContext(queryCtx, `SELECT active FROM billing_usage_meters WHERE id=?`, meterID).Scan(&active); err == sql.ErrNoRows {
		cancelQuery()
		return ErrBillingNotFound
	} else if err != nil {
		cancelQuery()
		return err
	}
	cancelQuery()
	if active != 1 {
		return ErrBillingConflict
	}
	body, err := json.Marshal(dimensions)
	if err != nil {
		return err
	}
	id, err := billingID()
	if err != nil {
		return err
	}
	_, err = s.writeExecContext(ctx, `INSERT INTO billing_usage_records(id,account_id,meter_id,value_micros,period_start,period_end,dimensions_json,idempotency_key,created_at) VALUES(?,?,?,?,?,?,?,?,?)`, id, accountID, meterID, valueMicros, periodStart, periodEnd, string(body), idem, nowUnix())
	return err
}

// CreateSubscription creates a subscription for a compatible active plan.
func (s *BillingService) CreateSubscription(ctx context.Context, accountID, planID, cycle, idempotencyKey string) (BillingSubscription, error) {
	accountID, planID = strings.TrimSpace(accountID), strings.TrimSpace(planID)
	cycle, idempotencyKey = strings.ToLower(strings.TrimSpace(cycle)), strings.TrimSpace(idempotencyKey)
	if accountID == "" || planID == "" || idempotencyKey == "" || (cycle != "monthly" && cycle != "yearly") {
		return BillingSubscription{}, ErrBillingInvalid
	}
	var currency, planName string
	var trialDays, graceDays int
	var monthlyMinor, yearlyMinor int64
	queryCtx, cancelQuery := context.WithTimeout(ctx, 15*time.Second)
	err := s.db.QueryRowContext(queryCtx, `SELECT p.currency,p.name,p.trial_days,p.grace_days,p.monthly_minor,p.yearly_minor FROM billing_plans p JOIN billing_accounts a ON a.id=? AND a.currency=p.currency WHERE p.id=? AND p.active=1 AND p.visibility IN ('public','authenticated')`, accountID, planID).Scan(&currency, &planName, &trialDays, &graceDays, &monthlyMinor, &yearlyMinor)
	cancelQuery()
	if err == sql.ErrNoRows {
		return BillingSubscription{}, ErrBillingNotFound
	}
	if err != nil {
		return BillingSubscription{}, err
	}
	amount := monthlyMinor
	if cycle == "yearly" {
		amount = yearlyMinor
	}
	start := nowUnix()
	end := time.Unix(start, 0).UTC().AddDate(0, 1, 0).Unix()
	if cycle == "yearly" {
		end = time.Unix(start, 0).UTC().AddDate(1, 0, 0).Unix()
	}
	id, err := billingID()
	if err != nil {
		return BillingSubscription{}, err
	}
	state, trialEnd := "PENDING_ACTIVATION", int64(0)
	if trialDays > 0 {
		state = "TRIALING"
		trialEnd = time.Unix(start, 0).UTC().AddDate(0, 0, trialDays).Unix()
		end = trialEnd
	} else if amount == 0 {
		state = "ACTIVE"
	}
	sub := BillingSubscription{ID: id, AccountID: accountID, PlanID: planID, State: state, Cycle: cycle, Currency: currency, PeriodStart: start, PeriodEnd: end, TrialEnd: trialEnd}
	var output BillingSubscription
	err = s.store.WriteWithOptions(ctx, store.UsersRole, 10*time.Second, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		var existing BillingSubscription
		err := tx.QueryRowContext(ctx, `SELECT id,account_id,plan_id,state,cycle,currency,period_start,period_end,trial_end,cancel_at_period_end FROM billing_subscriptions WHERE idempotency_key=?`, idempotencyKey).Scan(&existing.ID, &existing.AccountID, &existing.PlanID, &existing.State, &existing.Cycle, &existing.Currency, &existing.PeriodStart, &existing.PeriodEnd, &existing.TrialEnd, &existing.CancelAtPeriodEnd)
		if err == nil {
			if existing.AccountID != accountID || existing.PlanID != planID || existing.Cycle != cycle {
				return ErrBillingConflict
			}
			output = existing
			return nil
		}
		if err != sql.ErrNoRows {
			return err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO billing_subscriptions(id,account_id,plan_id,state,cycle,currency,period_start,period_end,trial_end,idempotency_key,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, id, accountID, planID, state, cycle, currency, start, end, trialEnd, idempotencyKey, start, start); err != nil {
			return err
		}
		if err = s.auditTx(ctx, tx, "system", "", "subscription.created", "subscription", id, "", "success", "", "", idempotencyKey); err != nil {
			return err
		}
		if amount > 0 && trialDays == 0 {
			if err = s.createSubscriptionInvoiceTx(ctx, tx, sub, planName, amount, time.Unix(start, 0).UTC().AddDate(0, 0, graceDays).Unix(), idempotencyKey); err != nil {
				return err
			}
		}
		output = sub
		return nil
	})
	return output, err
}

func (s *BillingService) createSubscriptionInvoiceTx(ctx context.Context, tx *sql.Tx, sub BillingSubscription, planName string, amount, dueAt int64, correlationID string) error {
	if amount <= 0 {
		return ErrBillingInvalid
	}
	var addressJSON, taxID string
	var verified bool
	if err := tx.QueryRowContext(ctx, `SELECT address_json,tax_id,tax_id_verified FROM billing_accounts WHERE id=?`, sub.AccountID).Scan(&addressJSON, &taxID, &verified); err != nil {
		return err
	}
	var address BillingAddress
	if err := json.Unmarshal([]byte(addressJSON), &address); err != nil {
		return ErrBillingInvalid
	}
	item := BillingInvoiceItem{Description: planName + " subscription (" + sub.Cycle + ")", ServiceType: "digital_service", Quantity: 1, UnitMinor: amount}
	var rate int64
	var reverse bool
	var ruleID string
	taxReview := address.Country == ""
	if address.Country != "" {
		var lookupErr error
		rate, reverse, ruleID, taxReview, lookupErr = lookupBillingTaxRule(ctx, tx, address.Country, address.Region, item.ServiceType, nowUnix())
		if lookupErr != nil {
			return lookupErr
		}
	}
	tax := int64(0)
	reverseUsed := verified && taxID != "" && reverse
	if !reverseUsed {
		tax = billingTaxAmount(amount, rate)
	}
	item.TaxRateBPS = rate
	if tax > math.MaxInt64-amount {
		return ErrBillingInvalid
	}
	ruleSnapshot, _ := json.Marshal(map[string]any{"rule_id": ruleID, "country": address.Country, "region": address.Region, "service_type": item.ServiceType, "rate_bps": rate, "tax_id_verified": verified, "reverse_charge": reverse})
	taxRecord := BillingTaxRecord{Country: address.Country, Region: address.Region, ServiceType: item.ServiceType, RateBPS: rate, TaxableMinor: amount, TaxMinor: tax, TaxID: taxID, ReverseCharge: reverseUsed, RuleSnapshot: ruleSnapshot}
	if _, err := tx.ExecContext(ctx, `INSERT INTO billing_sequences(prefix,next_number) VALUES('CSL-',0) ON CONFLICT(prefix) DO NOTHING`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE billing_sequences SET next_number=next_number+1 WHERE prefix='CSL-'`); err != nil {
		return err
	}
	var number int64
	if err := tx.QueryRowContext(ctx, `SELECT next_number FROM billing_sequences WHERE prefix='CSL-'`).Scan(&number); err != nil {
		return err
	}
	id, err := billingID()
	if err != nil {
		return err
	}
	issued := nowUnix()
	invoice := BillingInvoice{ID: id, AccountID: sub.AccountID, SubscriptionID: sub.ID, Number: fmt.Sprintf("CSL-%06d", number), State: "ISSUED", Currency: sub.Currency, SubtotalMinor: amount, TaxMinor: tax, TotalMinor: amount + tax, DueAt: dueAt, IssuedAt: issued, BillingAddress: address, TaxIDSnapshot: taxID, TaxIDVerifiedSnapshot: verified, NeedsTaxReview: taxReview, TaxRecords: []BillingTaxRecord{taxRecord}, Items: []BillingInvoiceItem{item}}
	snapshot, err := json.Marshal(invoice)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO billing_invoices(id,account_id,subscription_id,invoice_number,state,currency,subtotal_minor,tax_minor,total_minor,paid_minor,due_at,issued_at,snapshot_json,needs_tax_review,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, invoice.ID, invoice.AccountID, invoice.SubscriptionID, invoice.Number, invoice.State, invoice.Currency, invoice.SubtotalMinor, invoice.TaxMinor, invoice.TotalMinor, 0, invoice.DueAt, invoice.IssuedAt, string(snapshot), invoice.NeedsTaxReview, issued); err != nil {
		return err
	}
	itemID, err := billingID()
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO billing_invoice_items(id,invoice_id,description,service_type,quantity,unit_minor,total_minor,tax_rate_bps,tax_minor) VALUES(?,?,?,?,?,?,?,?,?)`, itemID, invoice.ID, item.Description, item.ServiceType, item.Quantity, item.UnitMinor, amount, item.TaxRateBPS, tax); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO billing_tax_records(id,invoice_id,country,region,service_type,rate_bps,taxable_minor,tax_minor,tax_id,reverse_charge,rule_snapshot,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, itemID, invoice.ID, taxRecord.Country, taxRecord.Region, taxRecord.ServiceType, taxRecord.RateBPS, taxRecord.TaxableMinor, taxRecord.TaxMinor, taxRecord.TaxID, taxRecord.ReverseCharge, string(taxRecord.RuleSnapshot), issued); err != nil {
		return err
	}
	return s.auditTx(ctx, tx, "system", "", "invoice.issued", "invoice", invoice.ID, "", "success", "", "", correlationID)
}

// UsageTotal returns the sum of observations wholly contained in a period.
func (s *BillingService) UsageTotal(ctx context.Context, accountID, meterID string, start, end int64) (int64, error) {
	if accountID == "" || meterID == "" || start < 1 || end <= start {
		return 0, ErrBillingInvalid
	}
	var total int64
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	err := s.db.QueryRowContext(queryCtx, `SELECT COALESCE(SUM(value_micros),0) FROM billing_usage_records WHERE account_id=? AND meter_id=? AND period_start>=? AND period_end<=?`, accountID, meterID, start, end).Scan(&total)
	return total, err
}

// SetTaxRate stores a jurisdiction rate used by server-side invoice calculation.
func (s *BillingService) SetTaxRate(ctx context.Context, country, region, serviceType string, rateBPS int64, reverseCharge bool, validFrom, validUntil int64) error {
	return s.SetTaxRateBy(ctx, country, region, serviceType, rateBPS, reverseCharge, validFrom, validUntil, "system", "", "")
}

func (s *BillingService) SetTaxRateBy(ctx context.Context, country, region, serviceType string, rateBPS int64, reverseCharge bool, validFrom, validUntil int64, actorType, actorID, ip string) error {
	country = strings.ToUpper(strings.TrimSpace(country))
	region, serviceType = strings.ToUpper(strings.TrimSpace(region)), strings.ToLower(strings.TrimSpace(serviceType))
	if len(country) != 2 || serviceType == "" || len(serviceType) > 80 || rateBPS < 0 || rateBPS > 10000 || validFrom < 1 || (validUntil != 0 && validUntil <= validFrom) {
		return ErrBillingInvalid
	}
	id, err := billingID()
	if err != nil {
		return err
	}
	_, err = s.writeExecContext(ctx, `INSERT INTO billing_tax_rates(id,country,region,service_type,rate_bps,reverse_charge,valid_from,valid_until,active) VALUES(?,?,?,?,?,?,?,?,1)`, id, country, region, serviceType, rateBPS, reverseCharge, validFrom, validUntil)
	if err != nil {
		return err
	}
	return s.audit(ctx, actorType, actorID, "tax_rate.created", "tax_rate", id, "", "success", "", ip, fmt.Sprintf("%s:%s:%s:%d", country, region, serviceType, validFrom))
}

type BillingTaxRate struct {
	ID            string `json:"id"`
	Country       string `json:"country"`
	Region        string `json:"region"`
	ServiceType   string `json:"service_type"`
	RateBPS       int64  `json:"rate_bps"`
	ReverseCharge bool   `json:"reverse_charge"`
	ValidFrom     int64  `json:"valid_from"`
	ValidUntil    int64  `json:"valid_until"`
	Active        bool   `json:"active"`
}

func (s *BillingService) ListTaxRates(ctx context.Context) ([]BillingTaxRate, error) {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	rows, err := s.db.QueryContext(queryCtx, `SELECT id,country,region,service_type,rate_bps,reverse_charge,valid_from,valid_until,active FROM billing_tax_rates ORDER BY country,region,service_type,valid_from DESC`)
	if err != nil {
		return nil, err
	}
	items := make([]BillingTaxRate, 0)
	for rows.Next() {
		var item BillingTaxRate
		if err := rows.Scan(&item.ID, &item.Country, &item.Region, &item.ServiceType, &item.RateBPS, &item.ReverseCharge, &item.ValidFrom, &item.ValidUntil, &item.Active); err != nil {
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

type billingTaxQueryRower interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// lookupBillingTaxRule prefers a rule valid at the invoice instant. When that
// cache entry has expired, the latest previously valid jurisdiction rule is
// retained as the fallback and the invoice is flagged for review. No cached
// jurisdiction data falls back to the configured zero-rate default.
func lookupBillingTaxRule(ctx context.Context, q billingTaxQueryRower, country, region, serviceType string, at int64) (int64, bool, string, bool, error) {
	country = strings.ToUpper(strings.TrimSpace(country))
	region = strings.ToUpper(strings.TrimSpace(region))
	serviceType = strings.ToLower(strings.TrimSpace(serviceType))
	var id string
	var rate int64
	var reverse bool
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := q.QueryRowContext(queryCtx, `SELECT id,rate_bps,reverse_charge FROM billing_tax_rates WHERE country=? AND region IN (?, '') AND service_type=? AND active=1 AND valid_from<=? AND (valid_until=0 OR valid_until>?) ORDER BY CASE WHEN region=? THEN 0 ELSE 1 END LIMIT 1`, country, region, serviceType, at, at, region).Scan(&id, &rate, &reverse)
	cancelQuery()
	if err == nil {
		return rate, reverse, id, false, nil
	}
	if err != sql.ErrNoRows {
		return 0, false, "", true, err
	}
	queryCtx, cancelQuery = context.WithTimeout(ctx, 5*time.Second)
	err = q.QueryRowContext(queryCtx, `SELECT id,rate_bps,reverse_charge FROM billing_tax_rates WHERE country=? AND region IN (?, '') AND service_type=? AND active=1 AND valid_from<=? ORDER BY CASE WHEN region=? THEN 0 ELSE 1 END,valid_from DESC LIMIT 1`, country, region, serviceType, at, region).Scan(&id, &rate, &reverse)
	cancelQuery()
	if err == nil {
		return rate, reverse, id, true, nil
	}
	if err != sql.ErrNoRows {
		return 0, false, "", true, err
	}
	queryCtx, cancelQuery = context.WithTimeout(ctx, 5*time.Second)
	err = q.QueryRowContext(queryCtx, `SELECT integer_value FROM billing_settings WHERE setting_key='default_tax_rate_bps'`).Scan(&rate)
	cancelQuery()
	if err == nil {
		return rate, false, "configured-default", true, nil
	}
	if err == sql.ErrNoRows {
		return 0, false, "", true, nil
	}
	return 0, false, "", true, err
}

func (s *BillingService) DefaultTaxRate(ctx context.Context) (int64, error) {
	var rate int64
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	err := s.db.QueryRowContext(queryCtx, `SELECT integer_value FROM billing_settings WHERE setting_key='default_tax_rate_bps'`).Scan(&rate)
	return rate, err
}

func (s *BillingService) SetDefaultTaxRateBy(ctx context.Context, rateBPS int64, actorType, actorID, ip string) error {
	if rateBPS < 0 || rateBPS > 10000 {
		return ErrBillingInvalid
	}
	_, err := s.writeExecContext(ctx, `INSERT INTO billing_settings(setting_key,integer_value,updated_at) VALUES('default_tax_rate_bps',?,?) ON CONFLICT(setting_key) DO UPDATE SET integer_value=excluded.integer_value,updated_at=excluded.updated_at`, rateBPS, nowUnix())
	if err != nil {
		return err
	}
	return s.audit(ctx, actorType, actorID, "tax.default_rate_updated", "tax_settings", "default_tax_rate_bps", "", "success", "", ip, fmt.Sprint(rateBPS))
}

// CalculateTax uses a valid configured rate, then a cached last-valid rate,
// and finally zero-rate default with a review flag.
func (s *BillingService) CalculateTax(ctx context.Context, country, region, serviceType string, taxableMinor int64, verifiedBusiness bool, taxID string, at int64) (int64, bool, error) {
	if taxableMinor < 0 || at < 1 {
		return 0, false, ErrBillingInvalid
	}
	country = strings.ToUpper(strings.TrimSpace(country))
	region, serviceType = strings.ToUpper(strings.TrimSpace(region)), strings.ToLower(strings.TrimSpace(serviceType))
	rate, reverse, _, review, err := lookupBillingTaxRule(ctx, s.db, country, region, serviceType, at)
	if err != nil {
		return 0, true, err
	}
	if verifiedBusiness && strings.TrimSpace(taxID) != "" && reverse {
		return 0, review, nil
	}
	return billingTaxAmount(taxableMinor, rate), review, nil
}

// ProvidersInPriorityOrder returns enabled external adapters in failover order.
func (s *BillingService) ProvidersInPriorityOrder(ctx context.Context) ([]string, error) {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	rows, err := s.db.QueryContext(queryCtx, `SELECT id FROM billing_providers WHERE id<>'manual' AND enabled=? AND state='ACTIVE' ORDER BY priority,id`, true)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return ids, nil
}

func (s *BillingService) audit(ctx context.Context, actorType, actorID, action, targetType, targetID, providerID, result, resultCode, ip, correlationID string) error {
	return s.auditTx(ctx, nil, actorType, actorID, action, targetType, targetID, providerID, result, resultCode, ip, correlationID)
}

func (s *BillingService) auditTx(ctx context.Context, tx *sql.Tx, actorType, actorID, action, targetType, targetID, providerID, result, resultCode, ip, correlationID string) error {
	id, err := billingID()
	if err != nil {
		return err
	}
	query := `INSERT INTO billing_audit_log(id,actor_type,actor_id,action,target_type,target_id,provider_id,result,result_code,ip_address,correlation_id,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`
	args := []any{id, actorType, actorID, action, targetType, targetID, providerID, result, resultCode, ip, correlationID, nowUnix()}
	if tx != nil {
		_, err = tx.ExecContext(ctx, query, args...)
		return err
	}
	_, err = s.writeExecContext(ctx, query, args...)
	return err
}
