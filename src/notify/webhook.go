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
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/webappsgo/caslink/src/config"
)

var webhookRetryDelays = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, 6 * time.Hour, 24 * time.Hour}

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
	AppURL         string `json:"app_url"`
	TrackingID     string `json:"tracking_id,omitempty"`
}

type WebhookDispatcher struct {
	db        webhookDatabase
	config    *config.ServerConfig
	configDir string
	version   string
	appURL    string
	client    *http.Client
	logMu     sync.Mutex
	lastLog   map[string]time.Time
}

type webhookDatabase interface {
	Exec(string, ...any) (sql.Result, error)
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func NewWebhookDispatcher(db webhookDatabase, cfg *config.ServerConfig, configDir, version, appURL string) (*WebhookDispatcher, error) {
	return NewWebhookDispatcherWithSecretState(db, cfg, configDir, version, appURL, true)
}

// NewWebhookDispatcherWithSecretState avoids writing signing secrets when the
// secrets file is unreadable; delivery remains unavailable until it is repaired.
func NewWebhookDispatcherWithSecretState(db webhookDatabase, cfg *config.ServerConfig, configDir, version, appURL string, secretsReadable bool) (*WebhookDispatcher, error) {
	if db == nil || cfg == nil {
		return nil, errors.New("webhook dispatcher requires a database and configuration")
	}
	d := &WebhookDispatcher{
		db: db, config: cfg, configDir: configDir, version: version, appURL: appURL,
		client:  &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }},
		lastLog: make(map[string]time.Time),
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS webhook_deliveries (
		id TEXT PRIMARY KEY, role TEXT NOT NULL, transport TEXT NOT NULL, event TEXT NOT NULL,
		payload BLOB NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_attempt TEXT NOT NULL,
		status TEXT NOT NULL DEFAULT 'pending', last_error TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL
	)`); err != nil {
		return nil, fmt.Errorf("create webhook delivery queue: %w", err)
	}
	if secretsReadable {
		if err := d.ensureSecrets(); err != nil {
			return nil, err
		}
	}
	return d, nil
}

func (d *WebhookDispatcher) ensureSecrets() error {
	for role, recipient := range d.roles() {
		for transport, endpoint := range recipient.Webhooks {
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

func webhookSecretKey(role, transport string) string {
	return "contact." + role + ".webhooks_" + transport + "_secret"
}

func (d *WebhookDispatcher) roles() map[string]config.ContactRecipient {
	return map[string]config.ContactRecipient{
		"admin":    d.config.Server.Contact.Admin,
		"security": d.config.Server.Contact.Security,
		"abuse":    d.config.Server.Contact.Abuse,
		"general":  d.config.Server.Contact.General,
	}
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
		ProjectVersion: d.version, AppURL: d.appURL, TrackingID: event.TrackingID}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for transport, endpoint := range recipient.Webhooks {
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

func (d *WebhookDispatcher) ProcessPending(ctx context.Context, limit int) error {
	if limit < 1 || limit > 100 {
		limit = 25
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	rows, err := d.db.QueryContext(ctx, `SELECT id, role, transport, event, payload, attempts FROM webhook_deliveries WHERE status = 'pending' AND next_attempt <= ? ORDER BY next_attempt LIMIT ?`, now, limit)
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
		var statusError httpStatusError
		if errors.As(err, &statusError) {
			safeError = statusError.Error()
		}
		d.logFailure(item.role, item.transport, safeError)
		attempts := item.attempts + 1
		if attempts > len(webhookRetryDelays) {
			_, err = d.db.ExecContext(ctx, `UPDATE webhook_deliveries SET attempts = ?, status = 'failed', last_error = ? WHERE id = ?`, attempts, safeError, item.id)
		} else {
			next := time.Now().UTC().Add(webhookRetryDelays[attempts-1]).Format(time.RFC3339Nano)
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
	endpoint := recipient.Webhooks[item.transport]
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
	u, err := url.Parse(requestURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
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
	appURL := d.appURL
	req.Header.Set("User-Agent", fmt.Sprintf("caslink/%s (+%s)", d.version, appURL))
	resp, err := d.client.Do(req)
	if err != nil {
		return errors.New("webhook request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return httpStatusError{status: resp.StatusCode}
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
	case "slack", "mattermost":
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
	case "pushover":
		u, err := url.Parse(endpoint)
		if err != nil {
			return "", nil, "", err
		}
		q := u.Query()
		form := url.Values{"user": {q.Get("user")}, "token": {q.Get("token")}, "title": {payload.Subject}, "message": {payload.Body}, "priority": {pushoverPriority(payload.Severity)}}
		q.Del("user")
		q.Del("token")
		u.RawQuery = q.Encode()
		return u.String(), []byte(form.Encode()), "application/x-www-form-urlencoded", nil
	case "gotify":
		u, err := url.Parse(endpoint)
		if err != nil {
			return "", nil, "", err
		}
		q := u.Query()
		q.Set("token", q.Get("token"))
		u.RawQuery = q.Encode()
		u.Path = strings.TrimRight(u.Path, "/") + "/message"
		body, err := json.Marshal(map[string]interface{}{"title": payload.Subject, "message": payload.Body, "priority": gotifyPriority(payload.Severity)})
		return u.String(), body, "application/json", err
	default:
		return endpoint, payloadBytes, "application/json", nil
	}
}

func pushoverPriority(severity string) string {
	if severity == "critical" {
		return "1"
	}
	return "0"
}
func gotifyPriority(severity string) int {
	switch severity {
	case "critical":
		return 8
	case "warning":
		return 5
	default:
		return 2
	}
}

type httpStatusError struct{ status int }

func (e httpStatusError) Error() string { return fmt.Sprintf("webhook returned HTTP %d", e.status) }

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
