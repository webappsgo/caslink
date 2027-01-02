package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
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
		cfg.Server.Contact.Admin.WebhooksGeneric = endpoint
	}
	dispatcher, err := NewWebhookDispatcher(db, cfg, secretDir, "1.2.3")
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
		if got := r.Header.Get("User-Agent"); got != "caslink/1.2.3" {
			t.Errorf("webhook User-Agent = %q, want project name and version only", got)
		}
		if strings.Contains(string(body), "app_url") {
			t.Errorf("webhook payload exposed app URL: %s", body)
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

func TestWebhookRolesFallbackPerTransport(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Contact.Admin.WebhooksGeneric = "https://admin.example.test/generic"
	cfg.Server.Contact.Admin.WebhooksDiscord = "https://admin.example.test/discord"
	cfg.Server.Contact.Security.WebhooksDiscord = "https://security.example.test/discord"
	cfg.Server.Contact.General.WebhooksSlack = "https://general.example.test/slack"
	dispatcher := &WebhookDispatcher{config: cfg}
	roles := dispatcher.roles()
	if got := roles["security"].WebhookURLs(); got["generic"] != cfg.Server.Contact.Admin.WebhooksGeneric || got["discord"] != cfg.Server.Contact.Security.WebhooksDiscord {
		t.Fatalf("security webhook fallback = %#v", got)
	}
	if got := roles["abuse"].WebhookURLs(); got["slack"] != cfg.Server.Contact.General.WebhooksSlack || got["discord"] != cfg.Server.Contact.Admin.WebhooksDiscord || got["generic"] != cfg.Server.Contact.Admin.WebhooksGeneric {
		t.Fatalf("abuse webhook fallback = %#v", got)
	}
	if got := roles["general"].WebhookURLs(); got["generic"] != cfg.Server.Contact.Admin.WebhooksGeneric || got["slack"] != cfg.Server.Contact.General.WebhooksSlack {
		t.Fatalf("general webhook fallback = %#v", got)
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

func TestWebhookRetryAfterExtendsScheduledDelay(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "120")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer server.Close()
	dispatcher, db := newWebhookTestDispatcher(t, server.URL, t.TempDir())
	dispatcher.client = server.Client()
	if err := dispatcher.Dispatch(context.Background(), "admin", WebhookEvent{Event: "test.failed", Subject: "Test", Severity: "warning"}); err != nil {
		t.Fatal(err)
	}
	before := time.Now().UTC()
	if err := dispatcher.ProcessPending(context.Background(), 10); err != nil {
		t.Fatal(err)
	}
	var attempts int
	var status, next string
	if err := db.QueryRow(`SELECT attempts, status, next_attempt FROM webhook_deliveries`).Scan(&attempts, &status, &next); err != nil {
		t.Fatal(err)
	}
	when, err := time.Parse(time.RFC3339Nano, next)
	if err != nil || attempts != 1 || status != "pending" || when.Before(before.Add(110*time.Second)) {
		t.Fatalf("Retry-After schedule: attempts=%d status=%q next=%q err=%v", attempts, status, next, err)
	}
}

func TestWebhookPermanentStatusDoesNotRetry(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }))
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
	var status string
	if err := db.QueryRow(`SELECT attempts, status FROM webhook_deliveries`).Scan(&attempts, &status); err != nil {
		t.Fatal(err)
	}
	if attempts != 1 || status != "failed" {
		t.Fatalf("permanent response: attempts=%d status=%q", attempts, status)
	}
}

func TestWebhookTargetAddressMustBePublic(t *testing.T) {
	for _, test := range []struct {
		name string
		ip   string
		want bool
	}{
		{name: "public IPv4", ip: "8.8.8.8", want: true},
		{name: "public IPv6", ip: "2606:4700:4700::1111", want: true},
		{name: "loopback", ip: "127.0.0.1"},
		{name: "private", ip: "10.0.0.8"},
		{name: "link local", ip: "169.254.169.254"},
		{name: "carrier grade NAT", ip: "100.100.100.200"},
		{name: "Azure metadata", ip: "168.63.129.16"},
		{name: "IPv6 unique local", ip: "fd00:ec2::254"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := webhookPublicIP(net.ParseIP(test.ip)); got != test.want {
				t.Fatalf("webhookPublicIP(%q) = %t, want %t", test.ip, got, test.want)
			}
		})
	}
}

func TestWebhookDialRejectsPrivateDNSAnswer(t *testing.T) {
	previousLookup := webhookIPLookup
	webhookIPLookup = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
	}
	t.Cleanup(func() { webhookIPLookup = previousLookup })
	if _, err := webhookDialContext(context.Background(), "tcp", "hooks.example.test:443"); err == nil {
		t.Fatal("webhook dial accepted a private DNS answer")
	}
}

func TestWebhookRetryTimeHonorsHTTPDate(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	want := now.Add(2 * time.Minute)
	got := webhookRetryTime(now, time.Minute, want.Format(http.TimeFormat))
	if !got.Equal(want) {
		t.Fatalf("webhookRetryTime() = %s, want %s", got, want)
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

func TestDispatchForOverlayRequestSkipsWebhook(t *testing.T) {
	dispatcher, db := newWebhookTestDispatcher(t, "https://hooks.example.test/contact", t.TempDir())
	if err := dispatcher.DispatchForRequest(context.Background(), "admin", WebhookEvent{Event: "test", Subject: "test", Severity: "info"}, true); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM webhook_deliveries`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("queued %d webhook deliveries for an overlay request", count)
	}
}
