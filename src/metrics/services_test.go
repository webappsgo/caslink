package metrics

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLokiIncludesConfiguredAuditLog(t *testing.T) {
	dir := t.TempDir()
	line := time.Now().UTC().Format(time.RFC3339) + " event=admin.login\n"
	if err := os.WriteFile(filepath.Join(dir, "security-events.log"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	metrics := &Metrics{}
	request := httptest.NewRequest("GET", "/", nil)
	response := httptest.NewRecorder()
	metrics.serveLoki(response, request, Options{LogDir: dir, AuditLogFile: "security-events.log"})
	if response.Code != 200 {
		t.Fatalf("Loki response status = %d", response.Code)
	}
	if body := response.Body.String(); !strings.Contains(body, "security-events.log") || !strings.Contains(body, "admin.login") {
		t.Fatalf("Loki response omits configured audit log: %s", body)
	}
}
