package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/logger"
	"github.com/webappsgo/caslink/src/mode"
	"github.com/webappsgo/caslink/src/server/handler"
)

func TestMaintenanceFallbackHealthAndWriteResponses(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.AdminPath = "admin"
	cfg.Server.BaseURL = "/"
	now := time.Now().UTC()
	runtime := &maintenanceRuntime{
		reason:        "database_connection",
		since:         now.Add(-time.Minute),
		attempts:      2,
		lastAttempt:   now.Add(-time.Second),
		nextAttempt:   now.Add(10 * time.Second),
		retryInterval: 30 * time.Second,
	}
	srv := &Server{config: cfg, mode: mode.Development, maintenance: runtime, Version: "test", CommitID: "abc", BuildDate: "today", adminPath: "admin"}

	healthRequest := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	healthRequest.Header.Set("Accept", "application/json")
	healthResponse := httptest.NewRecorder()
	srv.maintenanceRequest(healthResponse, healthRequest)
	if healthResponse.Code != http.StatusServiceUnavailable {
		t.Fatalf("maintenance health status = %d, want 503", healthResponse.Code)
	}
	var health handler.HealthResponse
	if err := json.Unmarshal(healthResponse.Body.Bytes(), &health); err != nil {
		t.Fatalf("decode maintenance health: %v", err)
	}
	if health.Status != "maintenance" || health.Checks.Database != "error" || health.Maintenance == nil || health.Maintenance.SelfHealing.Attempts != 2 {
		t.Fatalf("maintenance health response = %+v", health)
	}

	apiHealthRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	apiHealthRequest.Header.Set("Accept", "application/json")
	apiHealthResponse := httptest.NewRecorder()
	srv.maintenanceRequest(apiHealthResponse, apiHealthRequest)
	var apiHealth handler.HealthResponse
	if apiHealthResponse.Code != http.StatusServiceUnavailable || json.Unmarshal(apiHealthResponse.Body.Bytes(), &apiHealth) != nil || apiHealth.Status != "maintenance" {
		t.Fatalf("maintenance API health status=%d body=%s", apiHealthResponse.Code, apiHealthResponse.Body.String())
	}

	writeRequest := httptest.NewRequest(http.MethodPost, "/api/v1/users", strings.NewReader(`{}`))
	writeResponse := httptest.NewRecorder()
	srv.maintenanceRequest(writeResponse, writeRequest)
	if writeResponse.Code != http.StatusServiceUnavailable || writeResponse.Header().Get("X-Maintenance-Mode") != "true" || writeResponse.Header().Get("X-Maintenance-Reason") != "database_connection" || writeResponse.Header().Get("Retry-After") == "" {
		t.Fatalf("maintenance write response status=%d headers=%v", writeResponse.Code, writeResponse.Header())
	}
	var envelope struct {
		OK      bool   `json:"ok"`
		Error   string `json:"error"`
		Details struct {
			Reason string `json:"reason"`
		} `json:"details"`
	}
	if err := json.Unmarshal(writeResponse.Body.Bytes(), &envelope); err != nil || envelope.OK || envelope.Error != "MAINTENANCE" || envelope.Details.Reason != "database_connection" {
		t.Fatalf("maintenance error envelope = %+v, decode error=%v", envelope, err)
	}

	adminRequest := httptest.NewRequest(http.MethodGet, "/server/admin", nil)
	adminResponse := httptest.NewRecorder()
	srv.maintenanceRequest(adminResponse, adminRequest)
	if adminResponse.Code != http.StatusOK || !strings.Contains(adminResponse.Body.String(), "Maintenance mode") || strings.Contains(adminResponse.Body.String(), "database://") {
		t.Fatalf("maintenance dashboard status=%d body=%s", adminResponse.Code, adminResponse.Body.String())
	}
}

func TestMaintenanceRecoveryRetriesThenHandsOff(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	called := 0
	full := &Server{}
	m := &maintenanceRuntime{
		reason:        "database_connection",
		since:         time.Now().UTC(),
		attempts:      1,
		retryInterval: time.Millisecond,
		build: func() (*Server, error) {
			called++
			if called == 1 {
				return nil, errors.New("still unavailable")
			}
			return full, nil
		},
	}
	recovered := make(chan *Server, 1)
	go m.recover(ctx, recovered)
	select {
	case got := <-recovered:
		if got != full || called != 2 {
			t.Fatalf("recovered server=%p, calls=%d", got, called)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("maintenance recovery did not retry and recover")
	}
}

func TestMaintenanceListenerHandsOffToRecoveredServer(t *testing.T) {
	t.Setenv("SMTP_HOST", "127.0.0.1")
	t.Setenv("SMTP_PORT", "1")
	t.Setenv("SMTP_TLS", "none")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	for _, name := range []string{"config", "data", "logs", "backups"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0700); err != nil {
			t.Fatalf("create %s directory: %v", name, err)
		}
	}
	cfg := config.DefaultConfig()
	writeTestEncryptionKey(t, filepath.Join(root, "config"), cfg)
	cfg.Server.Address = "127.0.0.1"
	cfg.Server.Port = listener.Addr().(*net.TCPAddr).Port
	cfg.Server.Healthz.Root.Enabled = true
	cfg.Server.FQDN = "localhost"
	cfg.Server.Domains = []string{"localhost"}
	cfg.Server.Mode = "development"
	cfg.Server.Scheduler.GeoIPUpdateEnabled = false
	geoIPTask := cfg.Server.Scheduler.Tasks["geoip_update"]
	geoIPTask.Enabled = false
	cfg.Server.Scheduler.Tasks["geoip_update"] = geoIPTask
	attempts := 0
	build := func() (*Server, error) {
		attempts++
		if attempts == 1 {
			return nil, errors.New("database remains unavailable")
		}
		return New(cfg, mode.Development, filepath.Join(root, "data"), filepath.Join(root, "logs"), "", (*logger.Logger)(nil), "test", "commit", "date", "", filepath.Join(root, "config"), filepath.Join(root, "backups"))
	}
	maintenance := newMaintenanceServer(cfg, mode.Development, filepath.Join(root, "data"), filepath.Join(root, "logs"), "", nil, "test", "commit", "date", "", filepath.Join(root, "config"), build)
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{}, 1)
	runResult := make(chan error, 1)
	finished := false
	go func() {
		runResult <- maintenance.StartWithListener(ctx, listener, nil, ready)
	}()
	t.Cleanup(func() {
		cancel()
		if !finished {
			select {
			case err := <-runResult:
				if err != nil {
					t.Errorf("maintenance server shutdown during cleanup: %v", err)
				}
			case <-time.After(35 * time.Second):
				t.Error("maintenance server did not stop during cleanup")
			}
		}
	})
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		t.Fatal("maintenance listener did not become ready")
	}
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: time.Second}
	defer client.CloseIdleConnections()
	response, err := client.Get("http://" + listener.Addr().String() + "/server/healthz")
	if err != nil {
		t.Fatalf("maintenance health request: %v", err)
	}
	healthBody, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatalf("read maintenance health response: %v", err)
	}
	if response.StatusCode != http.StatusServiceUnavailable || !strings.Contains(strings.ToLower(string(healthBody)), "maintenance") {
		t.Fatalf("maintenance health response = %d body=%q; want 503 with maintenance status", response.StatusCode, healthBody)
	}
	client.CloseIdleConnections()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		response, err = client.Get("http://" + listener.Addr().String() + "/server/healthz")
		if err == nil {
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil || response == nil || response.StatusCode != http.StatusOK {
		t.Fatalf("recovered health response = %v, error=%v; want 200", response, err)
	}
	cancel()
	select {
	case err := <-runResult:
		finished = true
		if err != nil {
			t.Fatalf("maintenance listener shutdown after recovery: %v", err)
		}
	case <-time.After(35 * time.Second):
		t.Fatal("recovered listener did not stop after cancellation")
	}
}

func TestMaintenanceAttemptLimitReportsExhausted(t *testing.T) {
	m := &maintenanceRuntime{reason: "database_connection", since: time.Now().UTC(), attempts: 1, maxAttempts: 1}
	if m.schedule(time.Second) {
		t.Fatal("maintenance scheduled a retry after max_attempts was reached")
	}
	info := m.healthInfo()
	if !info.SelfHealing.Exhausted || info.SelfHealing.Enabled || info.SelfHealing.NextAttempt != nil {
		t.Fatalf("exhausted health state = %+v", info.SelfHealing)
	}
}

func TestMaintenanceExhaustionNotificationRunsOnce(t *testing.T) {
	notifications := 0
	m := &maintenanceRuntime{
		reason:      "database_connection",
		since:       time.Now().UTC(),
		attempts:    1,
		maxAttempts: 1,
		onExhausted: func(reason string, attempts int, _ time.Time) {
			if reason != "database_connection" || attempts != 1 {
				t.Errorf("exhaustion notification = reason %q, attempts %d", reason, attempts)
			}
			notifications++
		},
	}
	m.failedAttempt(nil, time.Second)
	m.failedAttempt(nil, time.Second)
	m.notifyExhausted()
	if notifications != 1 {
		t.Fatalf("exhaustion notifications = %d, want 1", notifications)
	}
}
