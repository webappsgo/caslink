package metrics

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestValidateLokiPushURL(t *testing.T) {
	tests := []struct {
		name string
		url  string
		want bool
	}{
		{name: "private HTTP", url: "http://127.0.0.1:3100/loki/api/v1/push", want: true},
		{name: "loopback HTTP hostname", url: "http://localhost/loki/api/v1/push", want: true},
		{name: "public HTTPS", url: "https://logs.example.test/loki/api/v1/push", want: true},
		{name: "public HTTP host is checked when dialing", url: "http://logs.example.test/loki/api/v1/push", want: true},
		{name: "user information", url: strings.Join([]string{"https", "://", "user", ":", "password", "@logs.example.test/loki/api/v1/push"}, "")},
		{name: "query", url: "https://logs.example.test/loki/api/v1/push?token=private"},
		{name: "fragment", url: "https://logs.example.test/loki/api/v1/push#fragment"},
		{name: "wrong path", url: "https://logs.example.test/api/v1/push"},
		{name: "unsupported scheme", url: "ftp://logs.example.test/loki/api/v1/push"},
		{name: "invalid port", url: "https://logs.example.test:70000/loki/api/v1/push"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := validateLokiPushURL(test.url)
			if (err == nil) != test.want {
				t.Fatalf("validateLokiPushURL(%q) error = %v, want success %t", test.url, err, test.want)
			}
		})
	}
}

func TestNewLokiSinkValidatesAuthentication(t *testing.T) {
	base := LokiSinkConfig{Enabled: true, URL: "https://logs.example.test/loki/api/v1/push"}
	tests := []struct {
		name   string
		config LokiSinkConfig
		want   string
	}{
		{name: "bearer and basic conflict", config: LokiSinkConfig{Enabled: true, URL: base.URL, BearerToken: "token", Username: "user", Password: "pass"}, want: "either Loki bearer authentication or Basic authentication"},
		{name: "incomplete basic", config: LokiSinkConfig{Enabled: true, URL: base.URL, Username: "user"}, want: "requires both username and password"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := NewLokiSink(test.config)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("NewLokiSink() error = %v, want containing %q", err, test.want)
			}
		})
	}
}

func TestLokiSinkBatchesRedactsAndAuthenticates(t *testing.T) {
	requests := make(chan struct {
		body   []byte
		tenant string
		auth   string
	}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read push request: %v", err)
		}
		requests <- struct {
			body   []byte
			tenant string
			auth   string
		}{body: body, tenant: r.Header.Get("X-Scope-OrgID"), auth: r.Header.Get("Authorization")}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	sink, err := NewLokiSink(LokiSinkConfig{
		Enabled: true, URL: server.URL + "/loki/api/v1/push", Service: "caslink", Environment: "production",
		Tenant: "tenant-a", BearerToken: "push-secret", ForwardDebug: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	sink.SetRedactions([]string{"configured-secret"})
	sink.Enqueue(LokiLogEvent{Time: time.Date(2026, 12, 16, 17, 18, 19, 20, time.UTC), Level: "info", Line: "event configured-secret"})
	sink.Close()
	status := sink.Status()
	if status["state"] != "idle" || status["last_success_at"] == nil || status["last_failure_code"] != nil || status["queue_depth"] != 0 {
		t.Fatalf("successful delivery status = %#v", status)
	}
	select {
	case request := <-requests:
		if request.tenant != "tenant-a" || request.auth != "Bearer push-secret" {
			t.Fatalf("request headers tenant=%q authorization=%q", request.tenant, request.auth)
		}
		var payload struct {
			Streams []lokiStream `json:"streams"`
		}
		if err := json.Unmarshal(request.body, &payload); err != nil {
			t.Fatalf("decode Loki payload: %v", err)
		}
		if len(payload.Streams) != 1 || len(payload.Streams[0].Values) != 1 {
			t.Fatalf("Loki payload streams = %#v", payload.Streams)
		}
		labels := payload.Streams[0].Stream
		if labels["service"] != "caslink" || labels["environment"] != "production" || labels["level"] != "info" || len(labels) != 3 {
			t.Fatalf("Loki labels = %#v", labels)
		}
		value := payload.Streams[0].Values[0]
		if value[0] != "1797441499000000020" || !strings.Contains(value[1], "xxxxx") || strings.Contains(value[1], "configured-secret") {
			t.Fatalf("Loki value = %#v", value)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Loki sink did not flush on close")
	}
}

func TestLokiSinkStatusUsesStableFailureCode(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "private endpoint detail", http.StatusBadRequest)
	}))
	defer server.Close()
	sink, err := NewLokiSink(LokiSinkConfig{Enabled: true, URL: server.URL + "/loki/api/v1/push"})
	if err != nil {
		t.Fatal(err)
	}
	sink.Enqueue(LokiLogEvent{Level: "error", Line: "message"})
	sink.Close()
	status := sink.Status()
	if status["state"] != "error" || status["last_failure_code"] != "http_400" || status["queue_depth"] != 0 {
		t.Fatalf("failed delivery status = %#v", status)
	}
}

func TestLokiSinkDoesNotRetryNonIdempotentPostAfterResponse(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	sink, err := NewLokiSink(LokiSinkConfig{Enabled: true, URL: server.URL + "/loki/api/v1/push"})
	if err != nil {
		t.Fatal(err)
	}
	err = sink.sendBatch([]LokiLogEvent{{Level: "error", Line: "message"}})
	if err == nil {
		t.Fatal("sendBatch succeeded after HTTP 503")
	}
	if requests != 1 {
		t.Fatalf("Loki POST attempts = %d, want one attempt without an idempotency key", requests)
	}
}

func TestLokiSinkQueueDropsNewestAndFiltersDebug(t *testing.T) {
	sink := &LokiSink{config: LokiSinkConfig{}, queue: make(chan LokiLogEvent, 1)}
	sink.redactions.Store([]string{"private-value"})
	sink.Enqueue(LokiLogEvent{Level: "info", Line: "first private-value"})
	sink.Enqueue(LokiLogEvent{Level: "error", Line: "second"})
	if got := sink.DroppedEvents(); got != 1 {
		t.Fatalf("DroppedEvents() = %d, want 1", got)
	}
	queued := <-sink.queue
	if queued.Line != "first xxxxx" {
		t.Fatalf("queued message = %q, want redacted first event", queued.Line)
	}
	sink.Enqueue(LokiLogEvent{Level: "debug", Line: "debug event", Debug: true})
	if len(sink.queue) != 0 {
		t.Fatal("debug event was queued while forward_debug is disabled")
	}
}
