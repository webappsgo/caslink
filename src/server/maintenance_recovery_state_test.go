package server

import (
	"net/http"
	"os"
	"runtime"
	"testing"
	"time"
)

func TestMaintenanceRecoveryStatePersistsAndClears(t *testing.T) {
	dataDir := t.TempDir()
	want := maintenanceRecoveryState{Reason: "database_connection", Since: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)}
	if err := writeMaintenanceRecoveryState(dataDir, want); err != nil {
		t.Fatalf("write maintenance recovery state: %v", err)
	}
	got, err := readMaintenanceRecoveryState(dataDir)
	if err != nil {
		t.Fatalf("read maintenance recovery state: %v", err)
	}
	if got == nil || *got != want {
		t.Fatalf("maintenance recovery state = %#v, want %#v", got, want)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(maintenanceRecoveryPath(dataDir))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Errorf("maintenance recovery file mode = %04o, want 0600", info.Mode().Perm())
		}
	}
	if err := removeMaintenanceRecoveryState(dataDir); err != nil {
		t.Fatalf("remove maintenance recovery state: %v", err)
	}
	got, err = readMaintenanceRecoveryState(dataDir)
	if err != nil || got != nil {
		t.Fatalf("state after clear = %#v, %v; want nil, nil", got, err)
	}
}

func TestCurrentHealthStatusReportsDegraded(t *testing.T) {
	srv := &Server{healthAPI: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"degraded"}`))
	})}
	if got := srv.currentHealthStatus(); got != "degraded" {
		t.Fatalf("currentHealthStatus() = %q, want degraded", got)
	}
}
