package logger

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/config"
)

func TestRenderSampleLogErrorMatchesDocumentedExamples(t *testing.T) {
	jsonLine, err := RenderSampleLog("error", "json", "")
	if err != nil {
		t.Fatal(err)
	}
	var entry struct {
		Time  string `json:"time"`
		Level string `json:"level"`
		Msg   string `json:"msg"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal([]byte(jsonLine), &entry); err != nil {
		t.Fatalf("decode error sample: %v", err)
	}
	if entry.Time != "2024-10-10T13:55:40Z" || entry.Level != "ERROR" || entry.Msg != "Database connection failed" || entry.Error != "timeout" {
		t.Fatalf("error JSON sample = %+v", entry)
	}
	textLine, err := RenderSampleLog("error", "text", "")
	if err != nil {
		t.Fatal(err)
	}
	if want := "2024-10-10T13:55:40-04:00 [ERROR] Database connection failed: timeout"; textLine != want {
		t.Fatalf("error text sample = %q, want %q", textLine, want)
	}
}

func TestConfiguredAccessAndErrorFilesSurviveReopen(t *testing.T) {
	dir := t.TempDir()
	appLogger, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer appLogger.Close()
	if err := appLogger.ConfigureLogFormatsAt(config.LogsConfig{
		Access: config.AccessLogConfig{File: "requests.log"},
		Error:  config.ErrorLogConfig{File: "failures.log"},
	}, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	appLogger.Access("192.0.2.1", "GET", "/before", "HTTP/1.1", 200, 10, 0)
	appLogger.Error.Print("before error rotation")
	appLogger.Security.Printf("before security rotation")
	for _, name := range []string{"requests.log", "failures.log", "security.log"} {
		if err := os.Rename(filepath.Join(dir, name), filepath.Join(dir, name+".1")); err != nil {
			t.Fatal(err)
		}
	}
	if err := appLogger.Reopen(); err != nil {
		t.Fatal(err)
	}
	appLogger.Access("192.0.2.1", "GET", "/after", "HTTP/1.1", 200, 10, 0)
	appLogger.Error.Print("after error rotation")
	appLogger.Security.Printf("after security rotation")
	for _, check := range []struct{ name, want string }{
		{"requests.log", "/after"}, {"failures.log", "after error rotation"}, {"security.log", "after security rotation"},
	} {
		contents, err := os.ReadFile(filepath.Join(dir, check.name))
		if err != nil || !strings.Contains(string(contents), check.want) {
			t.Errorf("%s contents = %q, error = %v", check.name, contents, err)
		}
	}
}

func TestSchedulerUsesConfiguredServerLogFormat(t *testing.T) {
	dir := t.TempDir()
	appLogger, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer appLogger.Close()
	if err := appLogger.ConfigureLogFormatsAt(config.LogsConfig{
		Server: config.LogTypeConfig{Type: "json"},
	}, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	appLogger.Scheduler.Print("scheduled task started")

	line := strings.TrimSpace(readFile(t, filepath.Join(dir, "server.log")))
	var entry struct {
		Time  string `json:"time"`
		Level string `json:"level"`
		Msg   string `json:"msg"`
	}
	if err := json.Unmarshal([]byte(line), &entry); err != nil {
		t.Fatalf("scheduler log is not JSON: %v; line=%q", err, line)
	}
	if entry.Time == "" || entry.Level != "INFO" || entry.Msg != "scheduled task started" {
		t.Fatalf("scheduler JSON entry = %+v", entry)
	}
}

func TestRenderSampleLogAuditContainsRequiredFields(t *testing.T) {
	line, err := RenderSampleLog("audit", "json", "")
	if err != nil {
		t.Fatal(err)
	}
	var entry struct {
		ID       string `json:"id"`
		Time     string `json:"time"`
		Event    string `json:"event"`
		Category string `json:"category"`
		Severity string `json:"severity"`
		Actor    struct {
			Type string `json:"type"`
			ID   string `json:"id"`
			IP   string `json:"ip"`
		} `json:"actor"`
		Result string `json:"result"`
		Prev   string `json:"prev"`
	}
	if err := json.Unmarshal([]byte(line), &entry); err != nil {
		t.Fatalf("decode audit sample: %v", err)
	}
	if len(entry.ID) != 26 || entry.Time != "2025-01-15T10:30:00.123Z" || entry.Event != "admin.login" || entry.Category != "authentication" || entry.Severity != "info" {
		t.Fatalf("audit sample header fields = %+v", entry)
	}
	if entry.Actor.Type != "admin" || entry.Actor.ID != "steward" || entry.Actor.IP != "192.0.2.1" || entry.Result != "success" {
		t.Fatalf("audit sample actor/result = %+v, %q", entry.Actor, entry.Result)
	}
	if len(entry.Prev) != 64 || strings.Trim(entry.Prev, "0") != "" {
		t.Fatalf("audit sample prev = %q, want 64 lowercase hex zeroes", entry.Prev)
	}
}
