package server

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/config"
)

func TestValidateAutomatedClusterURL(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		valid   bool
		wantURL string
	}{
		{name: "secure primary", value: "https://primary.example.com", valid: true, wantURL: "https://primary.example.com"},
		{name: "private HTTP address", value: "http://10.0.0.4:8080", valid: true, wantURL: "http://10.0.0.4:8080"},
		{name: "single label HTTP host", value: "http://primary:8080", valid: true, wantURL: "http://primary:8080"},
		{name: "public HTTP", value: "http://primary.example.com", valid: false},
		{name: "path", value: "https://primary.example.com/admin", valid: false},
		{name: "credentials", value: "https://user:pass@primary.example.com", valid: false}, // trufflehog:ignore
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			parsed, err := validateAutomatedClusterURL(test.value)
			if (err == nil) != test.valid {
				t.Fatalf("validateAutomatedClusterURL(%q) error = %v, valid = %v", test.value, err, test.valid)
			}
			if test.valid && parsed.String() != test.wantURL {
				t.Fatalf("URL = %q, want %q", parsed.String(), test.wantURL)
			}
		})
	}
}

func TestClusterJoinMaintenanceMiddlewareBlocksApplicationRoutes(t *testing.T) {
	srv := &Server{config: &config.ServerConfig{}}
	srv.clusterJoinPending.Store(true)
	called := false
	wrapped := baseURLPathMiddleware("/app")(srv.clusterJoinMaintenanceMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})))

	blocked := httptest.NewRecorder()
	wrapped.ServeHTTP(blocked, httptest.NewRequest(http.MethodGet, "/app/", nil))
	if blocked.Code != http.StatusServiceUnavailable || blocked.Header().Get("X-Maintenance-Reason") != "cluster_join" || called {
		t.Fatalf("application route response = %d, reason=%q, next called=%v", blocked.Code, blocked.Header().Get("X-Maintenance-Reason"), called)
	}

	health := httptest.NewRecorder()
	wrapped.ServeHTTP(health, httptest.NewRequest(http.MethodGet, "/app/api/v1/server/healthz", nil))
	if health.Code != http.StatusServiceUnavailable || !bytes.Contains(health.Body.Bytes(), []byte(`cluster_join`)) || called {
		t.Fatalf("health response = %d, body=%s, next called=%v", health.Code, health.Body.String(), called)
	}

	identity := httptest.NewRecorder()
	wrapped.ServeHTTP(identity, httptest.NewRequest(http.MethodGet, "/app/api/v1/server/cluster/identity", nil))
	if identity.Code != http.StatusOK || !called {
		t.Fatalf("identity route response = %d, next called=%v", identity.Code, called)
	}
}

func TestAutomatedClusterJoinStopsAfterThreeMemberHops(t *testing.T) {
	var requests atomic.Int32
	var memberServer *httptest.Server
	memberServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if got := r.Header.Get("Authorization"); got != "Bearer "+strings.Repeat("k", 64) {
			t.Errorf("Authorization = %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"ok":true,"data":{"instance_id":"remote","role":"member","primary_url":%q}}`, memberServer.URL)
	}))
	defer memberServer.Close()

	srv := &Server{config: &config.ServerConfig{}}
	client := &http.Client{Timeout: time.Second}
	err := srv.tryAutomatedClusterJoin(context.Background(), client, mustParseAutomatedURL(t, memberServer.URL), strings.Repeat("k", 64), "local")
	if err == nil || !strings.Contains(err.Error(), "three hops") {
		t.Fatalf("join error = %v, want three-hop limit", err)
	}
	if got := requests.Load(); got != 3 {
		t.Fatalf("identity requests = %d, want 3", got)
	}
}

func mustParseAutomatedURL(t *testing.T, value string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(value)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}
