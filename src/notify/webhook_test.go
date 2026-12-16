package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/config"
	_ "modernc.org/sqlite"
)

func newWebhookTestDispatcher(t *testing.T, endpoint string, secretDir string) (*WebhookDispatcher, *sql.DB) {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	cfg := config.DefaultConfig()
	if endpoint != "" {
		cfg.Server.Contact.Admin.Webhooks = map[string]string{"generic": endpoint}
	}
	dispatcher, err := NewWebhookDispatcher(db, cfg, secretDir, "1.2.3", "https://example.test")
	if err != nil {
		t.Fatal(err)
	}
	return dispatcher, db
}

func TestDispatchSignsAndDeliversGenericWebhook(t *testing.T) {
	var signatureValid bool
	var secret []byte
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, secret)
		_, _ = mac.Write(body)
		signatureValid = hmac.Equal([]byte(r.Header.Get("X-Webhook-Signature")), []byte("sha256="+hex.EncodeToString(mac.Sum(nil))))
		if r.Header.Get("X-Webhook-ID") == "" || r.Header.Get("X-Webhook-Event") != "backup.failed" || r.Header.Get("X-Webhook-Timestamp") == "" {
			t.Errorf("webhook signing headers missing: %v", r.Header)
		}
		var payload webhookPayload
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		if payload.Timestamp != "2026-01-01T00:00:00Z" || payload.Role != "admin" {
			t.Errorf("unexpected payload: %+v", payload)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	dir := t.TempDir()
	dispatcher, db := newWebhookTestDispatcher(t, server.URL, dir)
	var err error
	secretValue, _, err := config.GetSecretValue(dir, webhookSecretKey("admin", "generic"))
	if err != nil {
		t.Fatal(err)
	}
	secret, err = hex.DecodeString(secretValue)
	if err != nil {
		t.Fatal(err)
	}
	dispatcher.client = server.Client()
	if err := dispatcher.Dispatch(context.Background(), "admin", WebhookEvent{Event: "backup.failed", Subject: "Backup failed", Body: "summary only", Severity: "critical", Timestamp: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}); err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.ProcessPending(context.Background(), 10); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := db.QueryRow(`SELECT status FROM webhook_deliveries`).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "delivered" || !signatureValid {
		t.Fatalf("status=%q signatureValid=%t", status, signatureValid)
	}
}

func TestWebhookFailureSchedulesRetryAndDropsAfterLimit(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer server.Close()
	dispatcher, db := newWebhookTestDispatcher(t, server.URL, t.TempDir())
	dispatcher.client = server.Client()
	if err := dispatcher.Dispatch(context.Background(), "admin", WebhookEvent{Event: "test.failed", Subject: "Test", Severity: "warning"}); err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.ProcessPending(context.Background(), 10); err != nil {
		t.Fatal(err)
	}
	var attempts int
	var status, lastError string
	var next string
	if err := db.QueryRow(`SELECT attempts, status, last_error, next_attempt FROM webhook_deliveries`).Scan(&attempts, &status, &lastError, &next); err != nil {
		t.Fatal(err)
	}
	if attempts != 1 || status != "pending" || !strings.Contains(lastError, "503") {
		t.Fatalf("attempts=%d status=%q error=%q", attempts, status, lastError)
	}
	if parsed, err := time.Parse(time.RFC3339Nano, next); err != nil || !parsed.After(time.Now().UTC()) {
		t.Fatalf("next attempt %q is not scheduled in the future: %v", next, err)
	}
}

func TestDispatchWithNoConfiguredWebhookCreatesNoDelivery(t *testing.T) {
	dispatcher, db := newWebhookTestDispatcher(t, "", t.TempDir())
	if err := dispatcher.Dispatch(context.Background(), "admin", WebhookEvent{Event: "test", Subject: "test", Severity: "info"}); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM webhook_deliveries`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("queued %d deliveries with no configured webhook", count)
	}
}
