package logger

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// readFile reads the entire contents of a file, failing the test on error.
func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	return string(data)
}

// TestNewCreatesRequiredFilesProductionMode verifies New() creates every
// required log file except debug.log when devMode is false, and that
// Close() releases the handles without error.
func TestNewCreatesRequiredFilesProductionMode(t *testing.T) {
	dir := t.TempDir()

	l, err := New(dir, false)
	if err != nil {
		t.Fatalf("New(%q, false) error = %v", dir, err)
	}
	defer l.Close()

	for _, name := range []string{"access.log", "server.log", "error.log", "audit.log", "security.log"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("expected %s to exist: %v", name, err)
		}
	}

	if _, err := os.Stat(filepath.Join(dir, "debug.log")); err == nil {
		t.Error("debug.log should not be created in production mode")
	}

	if l.Debug == nil {
		t.Error("Debug logger should never be nil, even in production mode (discard writer)")
	}
}

// TestNewCreatesDebugLogInDevMode verifies debug.log is only created when
// devMode is true, and that the Debug logger is wired to it.
func TestNewCreatesDebugLogInDevMode(t *testing.T) {
	dir := t.TempDir()

	l, err := New(dir, true)
	if err != nil {
		t.Fatalf("New(%q, true) error = %v", dir, err)
	}
	defer l.Close()

	if _, err := os.Stat(filepath.Join(dir, "debug.log")); err != nil {
		t.Errorf("expected debug.log to exist in dev mode: %v", err)
	}

	l.Debug.Print("hello from debug")
	l.Close()

	got := readFile(t, filepath.Join(dir, "debug.log"))
	if !strings.Contains(got, "hello from debug") {
		t.Errorf("debug.log = %q, want it to contain the logged message", got)
	}
}

func TestConfigureLevelFiltersChannelsAndDebugStreamIsSeparate(t *testing.T) {
	dir := t.TempDir()
	l, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.ConfigureLevel("warn"); err != nil {
		t.Fatal(err)
	}
	l.Server.Print("ordinary status")
	l.Server.Print("WARN service degraded")
	l.Error.Print("database failure")
	if got := readFile(t, filepath.Join(dir, "server.log")); strings.Contains(got, "ordinary status") || !strings.Contains(got, "WARN service degraded") {
		t.Fatalf("warn-level server log = %q", got)
	}
	if got := readFile(t, filepath.Join(dir, "error.log")); !strings.Contains(got, "database failure") {
		t.Fatalf("error-level log was suppressed: %q", got)
	}
	if err := l.ConfigureLevel("debug"); err != nil {
		t.Fatal(err)
	}
	l.Debug.Print("debug details")
	if _, err := os.Stat(filepath.Join(dir, "debug.log")); !os.IsNotExist(err) {
		t.Fatalf("debug.log exists while its channel is disabled: %v", err)
	}
	if err := l.ConfigureDebug(true); err != nil {
		t.Fatal(err)
	}
	l.Debug.Print("debug details")
	if got := readFile(t, filepath.Join(dir, "debug.log")); !strings.Contains(got, "debug details") {
		t.Fatalf("debug-level log = %q", got)
	}
	if err := l.ConfigureLevel("info"); err != nil {
		t.Fatal(err)
	}
	l.Debug.Print("suppressed debug details")
	if got := readFile(t, filepath.Join(dir, "debug.log")); strings.Contains(got, "suppressed debug details") {
		t.Fatalf("debug output remained enabled at info level: %q", got)
	}
	if err := l.ConfigureDebug(false); err != nil {
		t.Fatal(err)
	}
}

func TestConfigureLevelRejectsUnknownValues(t *testing.T) {
	l, err := New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.ConfigureLevel("verbose"); err == nil {
		t.Fatal("ConfigureLevel accepted an unsupported value")
	}
}

// TestNewCreatesMissingParentDirectory verifies New() creates the log
// directory (including any missing parents) rather than erroring.
func TestNewCreatesMissingParentDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "log", "dir")

	l, err := New(dir, false)
	if err != nil {
		t.Fatalf("New(%q, false) error = %v", dir, err)
	}
	defer l.Close()

	if _, err := os.Stat(dir); err != nil {
		t.Errorf("expected log dir to be created: %v", err)
	}
}

func TestReopenUsesRotatedLogFiles(t *testing.T) {
	dir := t.TempDir()
	l, err := New(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.Server.Print("before rotation")
	l.Scheduler.Print("scheduler before rotation")
	if err := os.Rename(filepath.Join(dir, "server.log"), filepath.Join(dir, "server.log.1")); err != nil {
		t.Fatal(err)
	}
	if err := l.Reopen(); err != nil {
		t.Fatalf("Reopen(): %v", err)
	}
	l.Server.Print("after rotation")
	l.Scheduler.Print("scheduler after rotation")
	if got := readFile(t, filepath.Join(dir, "server.log")); !strings.Contains(got, "after rotation") {
		t.Fatalf("new server.log = %q, want post-rotation message", got)
	}
	if got := readFile(t, filepath.Join(dir, "server.log.1")); strings.Contains(got, "after rotation") || !strings.Contains(got, "before rotation") {
		t.Fatalf("rotated log = %q, want only pre-rotation message", got)
	}
	if got := readFile(t, filepath.Join(dir, "server.log")); !strings.Contains(got, "scheduler after rotation") {
		t.Fatalf("new server.log = %q, want scheduler output after rotation", got)
	}
	if got := readFile(t, filepath.Join(dir, "server.log.1")); strings.Contains(got, "scheduler after rotation") || !strings.Contains(got, "scheduler before rotation") {
		t.Fatalf("rotated server.log = %q, want scheduler output only before rotation", got)
	}
}

// TestAccessWritesApacheCommonLogFormat verifies Access() writes a single
// well-formed Apache common log format line to access.log.
func TestAccessWritesApacheCommonLogFormat(t *testing.T) {
	dir := t.TempDir()
	l, err := New(dir, false)
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
	defer l.Close()

	l.Access("203.0.113.5", "GET", "/healthz", "HTTP/1.1", 200, 1234, 150*time.Millisecond)
	l.Close()

	got := readFile(t, filepath.Join(dir, "access.log"))
	lines := strings.Split(strings.TrimRight(got, "\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected exactly 1 access line, got %d: %q", len(lines), got)
	}
	line := lines[0]

	if !strings.HasPrefix(line, "203.0.113.5 - - [") {
		t.Errorf("access line does not start with expected IP/dash prefix: %q", line)
	}
	if !strings.Contains(line, `"GET /healthz HTTP/1.1"`) {
		t.Errorf("access line missing request line: %q", line)
	}
	if !strings.Contains(line, ` 200 1234 "-" "-" "-"`) {
		t.Errorf("access line missing status/bytes/referrer/user-agent/request-ID fields: %q", line)
	}
}

func TestAccessRequestOnNilLoggerIsIgnored(t *testing.T) {
	var logger *Logger
	logger.AccessRequest(AccessRequest{Method: "GET", Path: "/healthz", Status: 200})
}

// TestAccessMultipleLinesAreAppended verifies successive Access() calls
// append rather than overwrite, and are newline-delimited.
func TestAccessMultipleLinesAreAppended(t *testing.T) {
	dir := t.TempDir()
	l, err := New(dir, false)
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
	defer l.Close()

	l.Access("10.0.0.1", "GET", "/a", "HTTP/1.1", 200, 10, time.Millisecond)
	l.Access("10.0.0.2", "POST", "/b", "HTTP/1.1", 201, 20, 2*time.Millisecond)
	l.Close()

	got := readFile(t, filepath.Join(dir, "access.log"))
	lines := strings.Split(strings.TrimRight(got, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 access lines, got %d: %q", len(lines), got)
	}
	if !strings.Contains(lines[0], "/a") || !strings.Contains(lines[1], "/b") {
		t.Errorf("access lines out of order or missing paths: %v", lines)
	}
}

// TestAuditWritesValidJSONLines verifies Audit() writes one valid JSON
// object per call, with the documented fields, and auto-fills Time when
// the caller left it blank.
func TestAuditWritesValidJSONLines(t *testing.T) {
	dir := t.TempDir()
	l, err := New(dir, false)
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
	defer l.Close()

	id, err := l.AppendAudit(AuditEvent{
		Event:    "admin.login",
		Category: "authentication",
		Severity: "info",
		Actor:    AuditActor{Type: "admin", ID: "alice", IP: "203.0.113.9", UserAgent: "test-agent"},
		Target:   &AuditTarget{Type: "session", ID: "sess_abc123"},
		Details:  map[string]any{"mfa_used": true, "mfa_method": "totp"},
		Result:   "success",
	})
	if err != nil {
		t.Fatalf("AppendAudit(): %v", err)
	}
	l.Close()

	got := readFile(t, filepath.Join(dir, "audit.log"))
	lines := strings.Split(strings.TrimRight(got, "\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected exactly 1 audit line, got %d: %q", len(lines), got)
	}

	var ev AuditEvent
	if err := json.Unmarshal([]byte(lines[0]), &ev); err != nil {
		t.Fatalf("audit line is not valid JSON: %v (line=%q)", err, lines[0])
	}

	if ev.ID != id || len(ev.ID) != 26 || ev.Event != "admin.login" || ev.Category != "authentication" ||
		ev.Severity != "info" || ev.Actor.Type != "admin" || ev.Actor.ID != "alice" ||
		ev.Actor.IP != "203.0.113.9" || ev.Actor.UserAgent != "test-agent" || ev.Target == nil ||
		ev.Target.Type != "session" || ev.Target.ID != "sess_abc123" || ev.Result != "success" || ev.Prev != zeroAuditHash {
		t.Errorf("audit event fields did not round-trip: %+v", ev)
	}
	if _, err := time.Parse("2006-01-02T15:04:05.000Z", ev.Time); err != nil {
		t.Errorf("auto-filled Time is not UTC RFC3339 with milliseconds: %q (%v)", ev.Time, err)
	}
}

// TestAuditPreservesExplicitTime verifies Audit() does not overwrite a
// caller-supplied Time value.
func TestAuditPreservesExplicitTime(t *testing.T) {
	dir := t.TempDir()
	l, err := New(dir, false)
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
	defer l.Close()

	explicit := "2020-01-01T00:00:00.123456Z"
	if _, err := l.AppendAudit(AuditEvent{Time: explicit, Event: "test.event", Result: "success"}); err != nil {
		t.Fatal(err)
	}
	l.Close()

	got := readFile(t, filepath.Join(dir, "audit.log"))
	var ev AuditEvent
	if err := json.Unmarshal([]byte(strings.TrimSpace(got)), &ev); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if ev.Time != "2020-01-01T00:00:00.123Z" {
		t.Errorf("Time = %q, want millisecond UTC value", ev.Time)
	}
}

// TestAuditOmitsEmptyOptionalFields verifies the audit JSON leaves out
// zero-value optional fields (per the `omitempty` tags) rather than
// emitting empty strings, keeping audit lines compact.
func TestAuditOmitsEmptyOptionalFields(t *testing.T) {
	dir := t.TempDir()
	l, err := New(dir, false)
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
	defer l.Close()

	if _, err := l.AppendAudit(AuditEvent{Event: "server.started", Result: "success"}); err != nil {
		t.Fatal(err)
	}
	l.Close()

	got := readFile(t, filepath.Join(dir, "audit.log"))
	for _, field := range []string{"target", "details", "node_id", "reason", "source"} {
		if strings.Contains(got, `"`+field+`"`) {
			t.Errorf("audit line should omit empty field %q, got %q", field, got)
		}
	}
	var ev AuditEvent
	if err := json.Unmarshal([]byte(strings.TrimSpace(got)), &ev); err != nil {
		t.Fatal(err)
	}
	if ev.Actor.Type != "system" || ev.Result != "success" || ev.Prev != zeroAuditHash {
		t.Errorf("minimal event omitted required system fields: %+v", ev)
	}
}

// TestSecurityEventFormat verifies SecurityEvent() writes a
// fail2ban-compatible "TIMESTAMP [LEVEL] message" line.
func TestSecurityEventFormat(t *testing.T) {
	dir := t.TempDir()
	l, err := New(dir, false)
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
	defer l.Close()

	l.SecurityEvent("WARN", "Failed login for user bob from 198.51.100.7")
	l.Close()

	got := readFile(t, filepath.Join(dir, "security.log"))
	line := strings.TrimRight(got, "\n")

	if !strings.Contains(line, "[security] Failed login for user bob from 198.51.100.7") {
		t.Errorf("security line missing security marker/message: %q", line)
	}

	// The timestamp is everything before " [security]"; verify it parses as RFC3339.
	idx := strings.Index(line, " [security]")
	if idx <= 0 {
		t.Fatalf("could not locate level marker in %q", line)
	}
	ts := line[:idx]
	if _, err := time.Parse(time.RFC3339, ts); err != nil {
		t.Errorf("security event timestamp %q is not RFC3339: %v", ts, err)
	}
}

// TestServerAndErrorLoggersWriteToTheirFiles verifies the Server and Error
// stdlib loggers append their output to server.log and error.log
// respectively (in addition to stderr).
func TestErrorJSONIncludesMessageAndErrorFields(t *testing.T) {
	var output strings.Builder
	writer := &levelWriter{output: &output, threshold: debugLevel, defaultSeverity: errorLevel, format: "json"}
	if _, err := writer.Write([]byte("error 2026/12/16 12:00:00 Database connection failed: timeout\n")); err != nil {
		t.Fatal(err)
	}
	var record map[string]string
	if err := json.Unmarshal([]byte(strings.TrimSpace(output.String())), &record); err != nil {
		t.Fatalf("error log is not JSON: %v", err)
	}
	if record["level"] != "ERROR" || record["msg"] != "Database connection failed" || record["error"] != "timeout" {
		t.Fatalf("error JSON fields = %#v", record)
	}
}

func TestServerAndErrorLoggersWriteToTheirFiles(t *testing.T) {
	dir := t.TempDir()
	l, err := New(dir, false)
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
	defer l.Close()

	l.Server.Print("server started")
	l.Error.Print("something broke")
	l.Close()

	serverLog := readFile(t, filepath.Join(dir, "server.log"))
	if !strings.Contains(serverLog, "server started") {
		t.Errorf("server.log = %q, want it to contain the logged message", serverLog)
	}

	errorLog := readFile(t, filepath.Join(dir, "error.log"))
	if !strings.Contains(errorLog, "something broke") {
		t.Errorf("error.log = %q, want it to contain the logged message", errorLog)
	}
}

// TestZeroValueLoggerMethodsDoNotPanic verifies that calling the write
// methods on a Logger whose file handles were never opened (the zero
// value) is a safe no-op rather than a nil-pointer panic.
func TestZeroValueLoggerMethodsDoNotPanic(t *testing.T) {
	l := &Logger{}

	l.Access("1.2.3.4", "GET", "/", "HTTP/1.1", 200, 0, 0)
	l.Audit(AuditEvent{Action: "noop", Result: "ok"})
	l.SecurityEvent("INFO", "noop")
	l.Close()
}

// TestCloseIsIdempotentWithNilDebugFile verifies Close() tolerates the
// production-mode case where debugFile was never opened (nil).
func TestCloseIsIdempotentWithNilDebugFile(t *testing.T) {
	dir := t.TempDir()
	l, err := New(dir, false)
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
	l.Close()
}

func TestAuditHashChainDetectsTamperingAndContinues(t *testing.T) {
	dir := t.TempDir()
	l, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.AppendAudit(AuditEvent{Event: "server.started", Result: "success"}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.AppendAudit(AuditEvent{Event: "server.ready", Result: "success"}); err != nil {
		t.Fatal(err)
	}
	l.Close()

	path := filepath.Join(dir, "audit.log")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(data), `"severity":"info"`, `"severity":"warn"`, 1)
	if tampered == string(data) {
		t.Fatal("test could not alter an audit entry")
	}
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}

	l, err = New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, err := l.AppendAudit(AuditEvent{Event: "server.continued", Result: "success"}); err != nil {
		t.Fatal(err)
	}

	lines := strings.Split(strings.TrimSpace(readFile(t, path)), "\n")
	if len(lines) != 4 {
		t.Fatalf("audit line count = %d, want 4", len(lines))
	}
	var alert AuditEvent
	if err := json.Unmarshal([]byte(lines[2]), &alert); err != nil {
		t.Fatal(err)
	}
	if alert.Event != "security.audit_chain_broken" || alert.Severity != "critical" || alert.Result != "failure" {
		t.Fatalf("chain-break event = %+v", alert)
	}
	if !strings.Contains(string(data), `"id":"`) {
		t.Fatal("audit record is missing its ID")
	}
	hash := sha256.Sum256([]byte(lines[2]))
	var continued AuditEvent
	if err := json.Unmarshal([]byte(lines[3]), &continued); err != nil {
		t.Fatal(err)
	}
	if continued.Prev != hex.EncodeToString(hash[:]) {
		t.Errorf("continued event prev = %q, want hash of preceding line", continued.Prev)
	}
}

func TestAuditRotationWritesAnchorAndContinuesChain(t *testing.T) {
	dir := t.TempDir()
	l, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.AppendAudit(AuditEvent{Event: "server.started", Result: "success"}); err != nil {
		t.Fatal(err)
	}
	previous := l.auditPrev
	if err := os.Rename(filepath.Join(dir, "audit.log"), filepath.Join(dir, "audit.log.2026-01-01")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "audit.log"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := l.Reopen(); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(readFile(t, filepath.Join(dir, "audit.anchor"))); got != previous {
		t.Fatalf("audit anchor = %q, want %q", got, previous)
	}
	if _, err := l.AppendAudit(AuditEvent{Event: "server.restarted", Result: "success"}); err != nil {
		t.Fatal(err)
	}
	l.Close()

	l, err = New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	lines := strings.Split(strings.TrimSpace(readFile(t, filepath.Join(dir, "audit.log"))), "\n")
	var event AuditEvent
	if err := json.Unmarshal([]byte(lines[0]), &event); err != nil {
		t.Fatal(err)
	}
	if event.Prev != previous {
		t.Errorf("post-rotation first prev = %q, want anchor %q", event.Prev, previous)
	}
}

func TestAuditRotationDetectsTamperedClosedFile(t *testing.T) {
	dir := t.TempDir()
	l, err := New(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.AppendAudit(AuditEvent{Event: "server.started", Result: "success"}); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "audit.log")
	tamper, err := os.OpenFile(logPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	original := readFile(t, logPath)
	changed := strings.Replace(original, "server.started", "server.st4rted", 1)
	if changed == original {
		t.Fatal("failed to tamper with the closed audit entry")
	}
	if _, err := tamper.WriteAt([]byte(changed), 0); err != nil {
		t.Fatal(err)
	}
	if err := tamper.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(logPath, filepath.Join(dir, "audit.log.2026-01-01")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := l.Reopen(); err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	var alert AuditEvent
	if err := json.Unmarshal([]byte(strings.TrimSpace(readFile(t, logPath))), &alert); err != nil {
		t.Fatalf("decode rotation alert: %v", err)
	}
	if alert.Event != "security.audit_chain_broken" || alert.Severity != "critical" || alert.Result != "failure" {
		t.Fatalf("rotation alert = %+v", alert)
	}
	changedLine := strings.TrimSuffix(changed, "\n")
	wantAnchor := hashAuditLine([]byte(changedLine))
	if got := strings.TrimSpace(readFile(t, filepath.Join(dir, "audit.anchor"))); got != wantAnchor {
		t.Errorf("rotation anchor = %q, want tampered last-line hash %q", got, wantAnchor)
	}
	if alert.Prev != wantAnchor {
		t.Errorf("rotation alert prev = %q, want anchor %q", alert.Prev, wantAnchor)
	}
}

// TestAccessLineEndsWithNewline verifies each written access line is
// itself newline-terminated (line-oriented log format requirement).
func TestAccessLineEndsWithNewline(t *testing.T) {
	dir := t.TempDir()
	l, err := New(dir, false)
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
	l.Access("1.1.1.1", "GET", "/x", "HTTP/1.1", 204, 0, 0)
	l.Close()

	f, err := os.Open(filepath.Join(dir, "access.log"))
	if err != nil {
		t.Fatalf("open access.log: %v", err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			t.Errorf("close access log: %v", err)
		}
	}()

	scanner := bufio.NewScanner(f)
	count := 0
	for scanner.Scan() {
		count++
	}
	if count != 1 {
		t.Errorf("expected exactly 1 scanned line, got %d", count)
	}
}
