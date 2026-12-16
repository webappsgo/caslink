package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/config"
)

func TestAdminStatusAndStatsAreAggregateAndBounded(t *testing.T) {
	st := newSchemaTestStore(t)
	s := &Server{Version: "1.2.3", startedAt: time.Now().UTC().Add(-time.Minute), store: st, config: &config.ServerConfig{}}
	s.reqTotal = 12
	s.activeConn = 2

	status := httptest.NewRecorder()
	s.APIAdminStatus(status, httptest.NewRequest("GET", "/status", nil))
	if status.Code != 200 {
		t.Fatalf("status code = %d, body=%s", status.Code, status.Body)
	}
	var statusBody map[string]any
	if err := json.Unmarshal(status.Body.Bytes(), &statusBody); err != nil {
		t.Fatal(err)
	}
	if statusBody["version"] != "1.2.3" || statusBody["health"] != "ok" || statusBody["started_at"] == nil || statusBody["uptime_seconds"].(float64) < 0 {
		t.Fatalf("unexpected status payload: %#v", statusBody)
	}
	if (s.config.Paths.Data != "" && strings.Contains(status.Body.String(), s.config.Paths.Data)) || strings.Contains(status.Body.String(), "password") || strings.Contains(status.Body.String(), "user_id") {
		t.Fatalf("status leaked private details: %s", status.Body)
	}

	stats := httptest.NewRecorder()
	s.APIAdminStats(stats, httptest.NewRequest("GET", "/stats", nil))
	if stats.Code != 200 {
		t.Fatalf("stats code = %d, body=%s", stats.Code, stats.Body)
	}
	var statsBody map[string]any
	if err := json.Unmarshal(stats.Body.Bytes(), &statsBody); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"interval_at", "requests_total", "requests_per_second", "active_requests", "goroutines", "memory_bytes", "database_connections", "resources"} {
		if _, ok := statsBody[field]; !ok {
			t.Errorf("stats missing %q: %#v", field, statsBody)
		}
	}
	if statsBody["requests_total"] != float64(12) || statsBody["active_requests"] != float64(2) {
		t.Fatalf("unexpected request counters: %#v", statsBody)
	}
	if statsBody["users"] != nil || statsBody["orgs"] != nil {
		t.Fatalf("disabled capabilities should be null: %#v", statsBody)
	}
}

func TestAdminStatusReportsDatabaseFailureWithoutDetails(t *testing.T) {
	s := &Server{Version: "1.2.3", startedAt: time.Now().UTC(), store: nil}
	w := httptest.NewRecorder()
	s.APIAdminStatus(w, httptest.NewRequest("GET", "/status", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"health":"degraded"`) || !strings.Contains(w.Body.String(), `"code":"database_unavailable"`) {
		t.Fatalf("database failure status = %d, body=%s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), "error") && strings.Contains(w.Body.String(), "message") {
		t.Fatalf("status exposed a raw error: %s", w.Body)
	}
}
