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
	line, err := RenderSampleLog("audit", "ocsf", "")
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal([]byte(line), &fields); err != nil {
		t.Fatalf("decode OCSF audit sample: %v", err)
	}
	if fields["class_uid"] != float64(3002) || fields["category_uid"] != float64(3) || fields["activity_id"] != float64(1) || fields["type_uid"] != float64(300201) {
		t.Fatalf("OCSF audit mapping fields = %#v", fields)
	}
	if _, ok := fields["user"].(map[string]any); !ok {
		t.Fatalf("OCSF authentication sample has no required user object: %#v", fields)
	}
	var entry AuditEvent
	if err := json.Unmarshal([]byte(line), &entry); err != nil {
		t.Fatalf("decode audit sample: %v", err)
	}
	if len(entry.ID) != 26 || entry.Time != "2025-01-15T10:30:00.123Z" || entry.Event != "admin.login" || entry.Category != "authentication" || entry.Severity != "info" {
		t.Fatalf("audit sample header fields = %+v", entry)
	}
	if entry.Actor.Type != "admin" || entry.Actor.ID != "steward" || entry.Actor.IP != "" || entry.Result != "success" {
		t.Fatalf("audit sample actor/result = %+v, %q", entry.Actor, entry.Result)
	}
	if len(entry.Prev) != 64 || strings.Trim(entry.Prev, "0") != "" {
		t.Fatalf("audit sample prev = %q, want 64 lowercase hex zeroes", entry.Prev)
	}
}

func TestAuditCEFEncodingAndChainDecoding(t *testing.T) {
	line, err := RenderSampleLog("audit", "cef", "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(line, "192.0.2.1") || !strings.Contains(line, "cs1Label=prev") {
		t.Fatalf("CEF audit sample leaked an address or omitted the chain field: %s", line)
	}
	if !strings.Contains(line, "|admin.login|Admin login|3|") {
		t.Fatalf("CEF audit sample has an invalid event description: %s", line)
	}
	event, err := DecodeAuditLine([]byte(line))
	if err != nil {
		t.Fatalf("decode CEF audit sample: %v", err)
	}
	if event.Event != "admin.login" || event.Actor.Type != "admin" || event.Actor.ID != "steward" || event.Result != "success" || len(event.Prev) != 64 {
		t.Fatalf("decoded CEF audit event = %+v", event)
	}
	if event.Target != nil {
		t.Fatalf("CEF event without duid has target = %+v", event.Target)
	}
}

func TestDecodeCEFAuditLineRejectsInvalidChainAndDetails(t *testing.T) {
	valid, err := RenderSampleLog("audit", "cef", "")
	if err != nil {
		t.Fatal(err)
	}
	detailsAt := strings.LastIndex(valid, "cs2=")
	if detailsAt < 0 {
		t.Fatal("CEF sample has no details field")
	}
	for name, line := range map[string]string{
		"missing chain": strings.Replace(valid, " cs1="+strings.Repeat("0", 64), "", 1),
		"bad chain":     strings.Replace(valid, strings.Repeat("0", 64), strings.Repeat("z", 64), 1),
		"bad details":   valid[:detailsAt] + "cs2={",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeAuditLine([]byte(line)); err == nil {
				t.Fatal("invalid CEF audit line was accepted")
			}
		})
	}
}

func TestAuditOCSFMappingUsesSpecifiedFallbacks(t *testing.T) {
	base := AuditEvent{ID: "01JHZQ8M3K5N7P9R2T4V6W8X0Y", Time: "2025-01-15T10:30:00.123Z", Severity: "info", Result: "success", Prev: zeroAuditHash}
	for _, test := range []struct {
		name       string
		event      string
		result     string
		classUID   float64
		activityID float64
	}{
		{name: "lifecycle listed event", event: "server.ready", result: "success", classUID: 6002, activityID: 99},
		{name: "error listed event", event: "audit.mirror_failed", result: "failure", classUID: 6008, activityID: 1},
		{name: "unlisted success", event: "contact.test", result: "success", classUID: 3004, activityID: 99},
		{name: "unlisted failure", event: "contact.test", result: "failure", classUID: 6008, activityID: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			event := base
			event.Event, event.Result = test.event, test.result
			line, err := marshalAuditEvent(event, "ocsf", "1.0.0", false)
			if err != nil {
				t.Fatal(err)
			}
			var output map[string]any
			if err := json.Unmarshal(line, &output); err != nil {
				t.Fatal(err)
			}
			if output["class_uid"] != test.classUID || output["activity_id"] != test.activityID {
				t.Fatalf("mapping = class %v activity %v, want %v/%v", output["class_uid"], output["activity_id"], test.classUID, test.activityID)
			}
			if test.activityID == 99 && output["activity_name"] != test.event {
				t.Fatalf("activity_name = %v, want %q", output["activity_name"], test.event)
			}
		})
	}
}

func TestCEFDetailsDecodeRetainsMessageAndPCIAddress(t *testing.T) {
	event := AuditEvent{
		ID: "01JHZQ8M3K5N7P9R2T4V6W8X0Y", Time: "2025-01-15T10:30:00.123Z",
		Event: "security.ip_blocked", Category: "security", Severity: "warn",
		Actor: AuditActor{Type: "system", ID: "admin-1", IP: "192.0.2.1"}, Target: &AuditTarget{Type: "ip", ID: "198.51.100.2"},
		Reason: "repeated failed logins", Result: "success", Prev: zeroAuditHash,
	}
	line, err := marshalAuditEvent(event, "cef", "1.0.0", true)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeAuditLine(line)
	if err != nil {
		t.Fatalf("decode CEF event: %v", err)
	}
	if decoded.Reason != event.Reason || decoded.Actor.Type != event.Actor.Type || decoded.Actor.IP != event.Actor.IP || decoded.Target == nil || decoded.Target.ID != event.Target.ID {
		t.Fatalf("decoded CEF event lost message, PCI address, or target: %+v", decoded)
	}
}

func TestAuditAddressIsOnlyWrittenWhenPCIDSSIsEnabled(t *testing.T) {
	event := AuditEvent{
		ID: "01JHZQ8M3K5N7P9R2T4V6W8X0Y", Time: "2025-01-15T10:30:00.123Z",
		Event: "admin.login", Category: "authentication", Severity: "info",
		Actor: AuditActor{Type: "admin", ID: "steward", IP: "192.0.2.1"}, Result: "success", Prev: strings.Repeat("0", 64),
	}
	for _, format := range []string{"ocsf", "cef"} {
		withoutPCI, err := marshalAuditEvent(event, format, "1.0.0", false)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(withoutPCI), "192.0.2.1") {
			t.Errorf("%s audit line included a client address without PCI-DSS: %s", format, withoutPCI)
		}
		withPCI, err := marshalAuditEvent(event, format, "1.0.0", true)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(withPCI), "192.0.2.1") {
			t.Errorf("%s audit line omitted the PCI-DSS network address", format)
		}
	}
}
