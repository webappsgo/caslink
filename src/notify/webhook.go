package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/webappsgo/caslink/src/config"
)

var webhookRetryDelays = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, 6 * time.Hour, 24 * time.Hour}
var overlayWebhookSkipWarning sync.Once

type WebhookEvent struct {
	Event      string    `json:"event"`
	Subject    string    `json:"subject"`
	Body       string    `json:"body"`
	Severity   string    `json:"severity"`
	Timestamp  time.Time `json:"-"`
	TrackingID string    `json:"tracking_id,omitempty"`
}

type webhookPayload struct {
	Role           string `json:"role"`
	Event          string `json:"event"`
	Subject        string `json:"subject"`
	Body           string `json:"body"`
	Severity       string `json:"severity"`
	Timestamp      string `json:"timestamp"`
	ProjectName    string `json:"project_name"`
	ProjectVersion string `json:"project_version"`
	TrackingID     string `json:"tracking_id,omitempty"`
}

type WebhookDispatcher struct {
	db        webhookDatabase
	config    *config.ServerConfig
	configDir string
	version   string
	client    *http.Client
	logMu     sync.Mutex
	lastLog   map[string]time.Time
}

type webhookDatabase interface {
	Exec(string, ...any) (sql.Result, error)
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func NewWebhookDispatcher(db webhookDatabase, cfg *config.ServerConfig, configDir, version string) (*WebhookDispatcher, error) {
	return NewWebhookDispatcherWithSecretState(db, cfg, configDir, version, true)
}

// NewWebhookDispatcherWithSecretState avoids writing signing secrets when the
// secrets file is unreadable; delivery remains unavailable until it is repaired.
func NewWebhookDispatcherWithSecretState(db webhookDatabase, cfg *config.ServerConfig, configDir, version string, secretsReadable bool) (*WebhookDispatcher, error) {
	if db == nil || cfg == nil {
		return nil, errors.New("webhook dispatcher requires a database and configuration")
	}
	d := &WebhookDispatcher{
		db: db, config: cfg, configDir: configDir, version: version,
		client:  newWebhookHTTPClient(),
		lastLog: make(map[string]time.Time),
	}
	schemaCtx, schemaCancel := context.WithTimeout(context.Background(), 5*time.Minute)
	const schemaQuery = `CREATE TABLE IF NOT EXISTS webhook_deliveries (
		id TEXT PRIMARY KEY, role TEXT NOT NULL, transport TEXT NOT NULL, event TEXT NOT NULL,
		payload BLOB NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_attempt TEXT NOT NULL,
		status TEXT NOT NULL DEFAULT 'pending', last_error TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL
	)`
	var schemaErr error
	if schemaDB, ok := db.(interface {
		ExecSchemaContext(context.Context, string, ...any) (sql.Result, error)
	}); ok {
		_, schemaErr = schemaDB.ExecSchemaContext(schemaCtx, schemaQuery)
	} else {
		_, schemaErr = db.ExecContext(schemaCtx, schemaQuery)
	}
	if schemaErr != nil {
		schemaCancel()
		return nil, fmt.Errorf("create webhook delivery queue: %w", schemaErr)
	}
	schemaCancel()
	if secretsReadable {
		if err := d.ensureSecrets(); err != nil {
			return nil, err
		}
	}
	return d, nil
}

func (d *WebhookDispatcher) ensureSecrets() error {
	for role, recipient := range d.roles() {
		for transport, endpoint := range recipient.WebhookURLs() {
			if strings.TrimSpace(endpoint) == "" {
				continue
			}
			key := webhookSecretKey(role, transport)
			if _, exists, err := config.GetSecretValue(d.configDir, key); err != nil {
				return fmt.Errorf("read webhook signing secret for %s.%s: %w", role, transport, err)
			} else if exists {
				continue
			}
			secret := make([]byte, 32)
			if _, err := rand.Read(secret); err != nil {
				return fmt.Errorf("generate webhook signing secret: %w", err)
			}
			if err := config.SetSecretValue(d.configDir, key, hex.EncodeToString(secret)); err != nil {
				return fmt.Errorf("persist webhook signing secret for %s.%s: %w", role, transport, err)
			}
		}
	}
	return nil
}

// EnsureConfiguredSecrets creates signing keys for webhook URLs added at runtime.
func (d *WebhookDispatcher) EnsureConfiguredSecrets() error {
	return d.ensureSecrets()
}

func webhookSecretKey(role, transport string) string {
	return "contact." + role + ".webhooks." + transport + "_secret"
}

func (d *WebhookDispatcher) roles() map[string]config.ContactRecipient {
	contact := d.config.Server.Contact
	return map[string]config.ContactRecipient{
		"admin":    contact.Admin,
		"security": webhookRecipientFallback(contact.Security, contact.Admin),
		"abuse":    webhookRecipientFallback(contact.Abuse, contact.General, contact.Admin),
		"general":  webhookRecipientFallback(contact.General, contact.Admin),
	}
}

func webhookRecipientFallback(primary config.ContactRecipient, fallbacks ...config.ContactRecipient) config.ContactRecipient {
	values := primary.WebhookURLs()
	for transport, endpoint := range values {
		if endpoint != "" {
			continue
		}
		for _, fallback := range fallbacks {
			if endpoint = fallback.WebhookURLs()[transport]; endpoint != "" {
				break
			}
		}
		values[transport] = endpoint
	}
	primary.WebhooksTelegram = values["telegram"]
	primary.WebhooksDiscord = values["discord"]
	primary.WebhooksSlack = values["slack"]
	primary.WebhooksGeneric = values["generic"]
	return primary
}

func (d *WebhookDispatcher) Dispatch(ctx context.Context, role string, event WebhookEvent) error {
	recipient, ok := d.roles()[role]
	if !ok {
		return fmt.Errorf("unknown webhook role %q", role)
	}
	if event.Event == "" || event.Subject == "" || event.Severity == "" {
		return errors.New("webhook event, subject and severity are required")
	}
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC().Truncate(time.Second)
	} else {
		event.Timestamp = event.Timestamp.UTC().Truncate(time.Second)
	}
	payload := webhookPayload{Role: role, Event: event.Event, Subject: event.Subject, Body: event.Body,
		Severity: event.Severity, Timestamp: event.Timestamp.Format(time.RFC3339), ProjectName: "caslink",
		ProjectVersion: d.version, TrackingID: event.TrackingID}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for transport, endpoint := range recipient.WebhookURLs() {
		if strings.TrimSpace(endpoint) == "" {
			continue
		}
		id, err := uuid.NewV7()
		if err != nil {
			return fmt.Errorf("create webhook id: %w", err)
		}
		if _, err := d.db.ExecContext(ctx, `INSERT INTO webhook_deliveries (id, role, transport, event, payload, attempts, next_attempt, status, created_at) VALUES (?, ?, ?, ?, ?, 0, ?, 'pending', ?)`, id.String(), role, transport, event.Event, body, now, now); err != nil {
			return fmt.Errorf("queue webhook %s.%s: %w", role, transport, err)
		}
	}
	return nil
}

// DispatchForRequest skips optional webhook copies for requests served over an overlay.
func (d *WebhookDispatcher) DispatchForRequest(ctx context.Context, role string, event WebhookEvent, overlayRequest bool) error {
	if overlayRequest {
		overlayWebhookSkipWarning.Do(func() {
			log.Printf("WARN notify.webhook_skipped reason=overlay")
		})
		return nil
	}
	return d.Dispatch(ctx, role, event)
}

func (d *WebhookDispatcher) ProcessPending(ctx context.Context, limit int) error {
	if limit < 1 || limit > 100 {
		limit = 25
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	rows, err := d.db.QueryContext(queryCtx, `SELECT id, role, transport, event, payload, attempts FROM webhook_deliveries WHERE status = 'pending' AND next_attempt <= ? ORDER BY next_attempt LIMIT ?`, now, limit)
	if err != nil {
		return err
	}
	type delivery struct {
		id, role, transport, event string
		payload                    []byte
		attempts                   int
	}
	var due []delivery
	for rows.Next() {
		var item delivery
		if err := rows.Scan(&item.id, &item.role, &item.transport, &item.event, &item.payload, &item.attempts); err != nil {
			_ = rows.Close()
			return err
		}
		due = append(due, item)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, item := range due {
		err := d.deliver(ctx, item)
		if err == nil {
			_, err = d.db.ExecContext(ctx, `UPDATE webhook_deliveries SET status = 'delivered', last_error = '' WHERE id = ?`, item.id)
			if err != nil {
				return err
			}
			continue
		}
		safeError := "webhook delivery failed"
		retryable := false
		retryAfter := ""
		var statusError httpStatusError
		if errors.As(err, &statusError) {
			safeError = statusError.Error()
			retryable = statusError.retryable()
			retryAfter = statusError.retryAfter
		} else {
			var transportError webhookTransportError
			if errors.As(err, &transportError) {
				retryable = true
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		attempts := item.attempts + 1
		if !retryable || attempts > len(webhookRetryDelays) {
			d.logFailure(item.role, item.transport, safeError)
			_, err = d.db.ExecContext(ctx, `UPDATE webhook_deliveries SET attempts = ?, status = 'failed', last_error = ? WHERE id = ?`, attempts, safeError, item.id)
		} else {
			next := webhookRetryTime(time.Now().UTC(), webhookRetryDelays[attempts-1], retryAfter).Format(time.RFC3339Nano)
			_, err = d.db.ExecContext(ctx, `UPDATE webhook_deliveries SET attempts = ?, next_attempt = ?, last_error = ? WHERE id = ?`, attempts, next, safeError, item.id)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// Run retries queued webhook deliveries until ctx is canceled.
func (d *WebhookDispatcher) Run(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		if err := d.ProcessPending(ctx, 25); err != nil && ctx.Err() == nil {
			log.Printf("notify.webhook_queue_error: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (d *WebhookDispatcher) deliver(ctx context.Context, item struct {
	id, role, transport, event string
	payload                    []byte
	attempts                   int
}) error {
	recipient, ok := d.roles()[item.role]
	if !ok {
		return errors.New("webhook role is no longer configured")
	}
	endpoint := recipient.WebhookURLs()[item.transport]
	if strings.TrimSpace(endpoint) == "" {
		return errors.New("webhook endpoint is no longer configured")
	}
	secret, exists, err := config.GetSecretValue(d.configDir, webhookSecretKey(item.role, item.transport))
	if err != nil {
		return err
	}
	if !exists || secret == "" {
		return errors.New("webhook signing secret is missing")
	}
	secretBytes, err := hex.DecodeString(secret)
	if err != nil || len(secretBytes) != 32 {
		return errors.New("webhook signing secret is invalid")
	}
	requestURL, body, contentType, err := adapt(item.transport, endpoint, item.payload)
	if err != nil {
		return errors.New("webhook payload could not be adapted")
	}
	u, err := url.ParseRequestURI(requestURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return errors.New("webhook target must be an absolute HTTPS URL")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("X-Webhook-ID", item.id)
	req.Header.Set("X-Webhook-Event", item.event)
	req.Header.Set("X-Webhook-Timestamp", fmt.Sprintf("%d", time.Now().Unix()))
	mac := hmac.New(sha256.New, secretBytes)
	_, _ = mac.Write(body)
	req.Header.Set("X-Webhook-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	req.Header.Set("User-Agent", fmt.Sprintf("caslink/%s", d.version))
	resp, err := d.client.Do(req)
	if err != nil {
		return webhookTransportError{}
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return httpStatusError{status: resp.StatusCode, retryAfter: resp.Header.Get("Retry-After")}
	}
	return nil
}

func adapt(transport, endpoint string, payloadBytes []byte) (string, []byte, string, error) {
	var payload webhookPayload
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return "", nil, "", err
	}
	switch strings.ToLower(transport) {
	case "discord":
		body, err := json.Marshal(map[string]string{"content": payload.Subject + "\n" + payload.Body, "username": "caslink"})
		return endpoint, body, "application/json", err
	case "slack":
		body, err := json.Marshal(map[string]string{"text": payload.Subject + "\n" + payload.Body})
		return endpoint, body, "application/json", err
	case "telegram":
		u, err := url.Parse(endpoint)
		if err != nil {
			return "", nil, "", err
		}
		q := u.Query()
		q.Set("text", payload.Subject+"\n"+payload.Body)
		u.RawQuery = q.Encode()
		return u.String(), nil, "application/json", nil
	default:
		return endpoint, payloadBytes, "application/json", nil
	}
}

type httpStatusError struct {
	status     int
	retryAfter string
}

func (e httpStatusError) Error() string { return fmt.Sprintf("webhook returned HTTP %d", e.status) }

func (e httpStatusError) retryable() bool {
	return e.status == http.StatusRequestTimeout || e.status == http.StatusTooManyRequests || e.status >= 500 && e.status <= 599
}

type webhookTransportError struct{}

func (webhookTransportError) Error() string { return "webhook request failed" }

func webhookRetryTime(now time.Time, delay time.Duration, retryAfter string) time.Time {
	next := now.Add(delay)
	retryAfter = strings.TrimSpace(retryAfter)
	if seconds, err := strconv.ParseInt(retryAfter, 10, 64); err == nil && seconds > 0 && seconds <= int64((time.Duration(1<<63-1))/time.Second) {
		candidate := now.Add(time.Duration(seconds) * time.Second)
		if candidate.After(next) {
			return candidate
		}
		return next
	}
	if candidate, err := http.ParseTime(retryAfter); err == nil && candidate.After(next) {
		return candidate.UTC()
	}
	return next
}

func newWebhookHTTPClient() *http.Client {
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           webhookDialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
	}
	return &http.Client{
		Transport:     transport,
		Timeout:       15 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}
}

var webhookIPLookup = func(ctx context.Context, host string) ([]net.IPAddr, error) {
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

var webhookCGNAT = netip.MustParsePrefix("100.64.0.0/10")
var webhookMetadataIP = netip.MustParseAddr("168.63.129.16")

func webhookDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, errors.New("webhook target address is invalid")
	}
	var addresses []net.IPAddr
	if ip := net.ParseIP(host); ip != nil {
		addresses = []net.IPAddr{{IP: ip}}
	} else {
		addresses, err = webhookIPLookup(ctx, host)
		if err != nil || len(addresses) == 0 {
			return nil, errors.New("webhook target could not be resolved")
		}
	}
	for _, candidate := range addresses {
		if !webhookPublicIP(candidate.IP) {
			return nil, errors.New("webhook target resolves to a non-public address")
		}
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	var lastErr error
	for _, candidate := range addresses {
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(candidate.IP.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

func webhookPublicIP(ip net.IP) bool {
	address, err := netip.ParseAddr(ip.String())
	if err != nil {
		return false
	}
	address = address.Unmap()
	return address.IsGlobalUnicast() && !address.IsPrivate() && !address.IsLoopback() &&
		!address.IsLinkLocalUnicast() && !address.IsLinkLocalMulticast() && !address.IsUnspecified() &&
		!address.IsMulticast() && !webhookCGNAT.Contains(address) && address != webhookMetadataIP
}

func (d *WebhookDispatcher) logFailure(role, transport, safeError string) {
	key := role + "." + transport
	now := time.Now()
	d.logMu.Lock()
	if now.Sub(d.lastLog[key]) >= time.Minute {
		log.Printf("notify.webhook_failed role=%s transport=%s error=%q", role, transport, safeError)
		d.lastLog[key] = now
	}
	d.logMu.Unlock()
}
