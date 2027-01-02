// Package logger implements the log file subsystem required by AI.md PART 13.
//
// Log files created:
//   - access.log  — one line per HTTP request (Apache common log format)
//   - server.log  — application lifecycle events (text)
//   - error.log   — errors and warnings (text)
//   - audit.log   — security-relevant events (JSON Lines — machine-parseable)
//   - security.log — fail2ban-compatible auth failure records (text)
//   - debug.log   — verbose debug output (text; written only in dev mode)
//
// All log files are plain ASCII; no ANSI codes.
// Rotation trigger: each file is capped at 50 MB; weekly rotation for most,
// daily for audit.log. Full rotation is handled by the external OS log
// rotation tooling (logrotate) or the scheduler's log_rotation task.
package logger

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/webappsgo/caslink/src/config"
	appmetrics "github.com/webappsgo/caslink/src/metrics"
)

const zeroAuditHash = "0000000000000000000000000000000000000000000000000000000000000000"

var auditFilenamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func validAuditFilename(name string) bool { return auditFilenamePattern.MatchString(name) }

// ConsoleMu serializes console records with single-write startup banners.
var ConsoleMu sync.Mutex

var auditEmailPattern = regexp.MustCompile(`(?i)[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b`)
var auditSecretPattern = regexp.MustCompile(`(?i)\b(password|token|secret|key|[a-z0-9]+[_-](?:key|token|secret|password)|recovery[_-]?key|private[_-]?key|authorization|credential)\s*[:=]\s*([^\s;,]+)`)
var auditTokenPattern = regexp.MustCompile(`(?i)\b(adm|usr|org|mtr)_[a-z0-9]{32}\b`)

type consoleWriter struct{ writer io.Writer }

func (w consoleWriter) Write(value []byte) (int, error) {
	ConsoleMu.Lock()
	defer ConsoleMu.Unlock()
	return w.writer.Write(value)
}

type logLevel uint8

const (
	debugLevel logLevel = iota
	infoLevel
	warnLevel
	errorLevel
)

type levelWriter struct {
	mu              sync.RWMutex
	output          io.Writer
	threshold       logLevel
	defaultSeverity logLevel
	format          string
	syslog          *remoteSyslogSink
	loki            *appmetrics.LokiSink
	source          string
}

func (w *levelWriter) Write(value []byte) (int, error) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	severity := w.defaultSeverity
	message := strings.ToLower(string(value))
	if strings.Contains(message, "warn") || strings.Contains(message, "warning") {
		severity = warnLevel
	}
	if strings.Contains(message, "error") || strings.Contains(message, "fatal") {
		severity = errorLevel
	}
	if severity < w.threshold {
		return len(value), nil
	}
	if w.format == "json" {
		level := "INFO"
		switch severity {
		case debugLevel:
			level = "DEBUG"
		case warnLevel:
			level = "WARN"
		case errorLevel:
			level = "ERROR"
		}
		message := applicationLogMessage(string(value))
		record := map[string]string{"time": time.Now().UTC().Format(time.RFC3339), "level": level, "msg": message}
		if severity == errorLevel {
			errorText := message
			if summary, detail, found := strings.Cut(message, ": "); found {
				record["msg"] = summary
				errorText = detail
			}
			record["error"] = errorText
		}
		line, err := json.Marshal(record)
		if err != nil {
			return 0, err
		}
		line = append(line, '\n')
		written, writeErr := w.output.Write(line)
		if writeErr == nil && w.syslog != nil {
			w.syslog.enqueue(syslogEvent{severity: syslogSeverityName(severity), message: strings.TrimSpace(string(value)), msgID: "APP", category: w.source})
		}
		if writeErr == nil && w.loki != nil {
			w.loki.Enqueue(appmetrics.LokiLogEvent{Time: time.Now().UTC(), Level: syslogSeverityName(severity), Line: string(value), Debug: severity == debugLevel})
		}
		return written, writeErr
	}
	written, writeErr := w.output.Write(value)
	if writeErr == nil && w.syslog != nil {
		w.syslog.enqueue(syslogEvent{severity: syslogSeverityName(severity), message: strings.TrimSpace(string(value)), msgID: "APP", category: w.source})
	}
	if writeErr == nil && w.loki != nil {
		w.loki.Enqueue(appmetrics.LokiLogEvent{Time: time.Now().UTC(), Level: syslogSeverityName(severity), Line: string(value), Debug: severity == debugLevel})
	}
	return written, writeErr
}

func applicationLogMessage(value string) string {
	fields := strings.Fields(strings.TrimSpace(value))
	if len(fields) >= 4 && (fields[0] == "server" || fields[0] == "error" || fields[0] == "debug" || fields[0] == "scheduler") {
		if _, err := time.Parse("2006/01/02 15:04:05", fields[1]+" "+fields[2]); err == nil {
			return strings.Join(fields[3:], " ")
		}
	}
	return strings.TrimSpace(value)
}

func syslogSeverityName(level logLevel) string {
	switch level {
	case debugLevel:
		return "debug"
	case warnLevel:
		return "warning"
	case errorLevel:
		return "error"
	default:
		return "info"
	}
}

func (w *levelWriter) setLevel(level logLevel) {
	w.mu.Lock()
	w.threshold = level
	w.mu.Unlock()
}

func (w *levelWriter) setOutput(output io.Writer) {
	w.mu.Lock()
	w.output = output
	w.mu.Unlock()
}

func (w *levelWriter) setFormat(format string) {
	w.mu.Lock()
	w.format = format
	w.mu.Unlock()
}

func (w *levelWriter) setSyslog(sink *remoteSyslogSink) {
	w.mu.Lock()
	w.syslog = sink
	w.mu.Unlock()
}

func (w *levelWriter) setLoki(sink *appmetrics.LokiSink) {
	w.mu.Lock()
	w.loki = sink
	w.mu.Unlock()
}

func parseLogLevel(value string) (logLevel, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "debug":
		return debugLevel, true
	case "info":
		return infoLevel, true
	case "warn":
		return warnLevel, true
	case "error":
		return errorLevel, true
	default:
		return infoLevel, false
	}
}

func init() {
	log.SetOutput(consoleWriter{writer: os.Stderr})
}

// Logger holds handles for each log channel.
type Logger struct {
	mu                 sync.Mutex
	logDir             string
	auditFilename      string
	accessFilename     string
	serverFilename     string
	errorFilename      string
	securityFilename   string
	debugFilename      string
	devMode            bool
	level              logLevel
	auditConfig        AuditConfig
	auditFileMode      os.FileMode
	accessFormat       string
	accessCustom       string
	securityFormat     string
	auditFormat        string
	syslogSink         *remoteSyslogSink
	lokiSink           *appmetrics.LokiSink
	syslogForwardDebug bool
	syslogRedactions   []string
	syslogDroppedBase  atomic.Uint64

	accessFile          *os.File
	serverFile          *os.File
	errorFile           *os.File
	auditFile           *os.File
	auditPrev           string
	auditStartPrev      string
	auditNeedsSeparator bool
	securityFile        *os.File
	debugFile           *os.File
	serverWriter        *levelWriter
	errorWriter         *levelWriter
	schedulerWriter     *levelWriter
	debugWriter         *levelWriter

	// stdlib loggers backed by the files above.
	Server    *log.Logger
	Error     *log.Logger
	Security  *log.Logger
	Debug     *log.Logger
	Scheduler *log.Logger
}

type securityLogWriter struct {
	logger *Logger
}

func (w securityLogWriter) Write(line []byte) (int, error) {
	if w.logger == nil {
		return 0, errors.New("security logger is unavailable")
	}
	w.logger.mu.Lock()
	defer w.logger.mu.Unlock()
	if w.logger.securityFile == nil {
		return 0, errors.New("security log file is unavailable")
	}
	written, err := w.logger.securityFile.Write(line)
	if err == nil && written == len(line) && w.logger.syslogSink != nil {
		w.logger.syslogSink.enqueue(syslogEvent{
			severity: "warning", message: strings.TrimSpace(string(line)), msgID: "SECURITY", category: "security",
		})
	}
	if err == nil && written == len(line) && w.logger.lokiSink != nil {
		w.logger.lokiSink.Enqueue(appmetrics.LokiLogEvent{Time: time.Now().UTC(), Level: "warning", Line: string(line)})
	}
	if err == nil && written != len(line) {
		err = io.ErrShortWrite
	}
	return written, err
}

// AuditConfig controls event selection and field masking for audit.log.
type AuditConfig struct {
	Enabled          bool
	Format           string
	ProductVersion   string
	PCIEnabled       bool
	Compliance       config.ComplianceConfig
	Events           map[string]bool
	MaskUsernames    bool
	IncludeUserAgent bool
	Rotate           string
	Keep             string
	Compress         bool
}

// ConfigureAudit replaces the audit policy after configuration files load.
func (l *Logger) ConfigureAudit(config AuditConfig) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	config.Events = cloneAuditEvents(config.Events)
	config.Format = strings.ToLower(strings.TrimSpace(config.Format))
	if config.Format == "" {
		config.Format = "ocsf"
	}
	minimum := minimumAuditRetention(config.Compliance)
	if minimum != "" && !strings.EqualFold(strings.TrimSpace(config.Keep), "forever") && !auditRetentionAtLeast(config.Keep, minimum) {
		config.Keep = minimum
	}
	l.auditFormat = config.Format
	l.auditConfig = config
}

// AuditPCIEnabled reports whether audit events may record their source IP.
func (l *Logger) AuditPCIEnabled() bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.auditConfig.PCIEnabled
}

func minimumAuditRetention(compliance config.ComplianceConfig) string {
	minimum := 0
	for _, standard := range []struct {
		enabled bool
		years   int
	}{{compliance.GDPR, 1}, {compliance.CCPA, 1}, {compliance.HIPAA, 6}, {compliance.SOC2, 1}, {compliance.PCIDSS, 1}, {compliance.ISO27001, 3}, {compliance.FedRAMP, 1}, {compliance.LGPD, 1}, {compliance.PIPEDA, 2}, {compliance.APPI, 1}, {compliance.PDPA, 1}} {
		if standard.enabled && standard.years > minimum {
			minimum = standard.years
		}
	}
	if minimum == 0 {
		return ""
	}
	return fmt.Sprintf("%dy", minimum)
}

func auditRetentionAtLeast(configured, minimum string) bool {
	configured = strings.ToLower(strings.TrimSpace(configured))
	if configured == "forever" {
		return true
	}
	if !strings.HasSuffix(configured, "d") && !strings.HasSuffix(configured, "w") && !strings.HasSuffix(configured, "mo") && !strings.HasSuffix(configured, "m") && !strings.HasSuffix(configured, "y") {
		return false
	}
	current, currentErr := auditRetention(configured)
	required, requiredErr := auditRetention(minimum)
	return currentErr == nil && requiredErr == nil && current >= required
}

// ConfigureSyslogRedactions adds configured secret values that must be masked
// before remote syslog delivery.
func (l *Logger) ConfigureSyslogRedactions(values []string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.syslogRedactions = append([]string(nil), values...)
	if l.syslogSink != nil {
		l.syslogSink.setRedactions(l.syslogRedactions)
	}
	if l.lokiSink != nil {
		l.lokiSink.SetRedactions(l.syslogRedactions)
	}
	l.mu.Unlock()
}

// ConfigureLoki replaces the asynchronous remote Loki sink.
func (l *Logger) ConfigureLoki(settings appmetrics.LokiSinkConfig) error {
	if l == nil {
		return fmt.Errorf("logger is required")
	}
	next, err := appmetrics.NewLokiSink(settings)
	if err != nil {
		return err
	}
	l.mu.Lock()
	old := l.lokiSink
	l.lokiSink = next
	if next != nil {
		next.SetRedactions(l.syslogRedactions)
	}
	for _, writer := range []*levelWriter{l.serverWriter, l.errorWriter, l.schedulerWriter, l.debugWriter} {
		if writer != nil {
			writer.setLoki(next)
		}
	}
	l.mu.Unlock()
	if old != nil {
		old.Close()
	}
	return nil
}

// ConfigureLokiFromConfig loads remote Loki credentials from secrets.yml.
func (l *Logger) ConfigureLokiFromConfig(cfg *config.ServerConfig, configDir string) error {
	if cfg == nil {
		return fmt.Errorf("configuration is required")
	}
	settings := appmetrics.LokiSinkConfig{
		Enabled: cfg.Server.Metrics.Loki.Enabled, URL: cfg.Server.Metrics.Loki.URL,
		Service: "caslink", Environment: cfg.Server.Metrics.Loki.Environment,
		Tenant: cfg.Server.Metrics.Loki.Tenant, ForwardDebug: cfg.Server.Metrics.Loki.Debug,
	}
	for key, target := range map[string]*string{
		"metrics.loki.token.push": &settings.BearerToken,
		"metrics.loki.username":   &settings.Username,
		"metrics.loki.password":   &settings.Password,
	} {
		value, found, err := config.GetSecretValue(configDir, key)
		if err != nil {
			return fmt.Errorf("read Loki credentials: %w", err)
		}
		if found {
			*target = value
		}
	}
	redactions := ConfiguredSecretValues(cfg)
	for _, value := range []string{settings.BearerToken, settings.Username, settings.Password} {
		if value != "" {
			redactions = append(redactions, value)
		}
	}
	l.ConfigureSyslogRedactions(redactions)
	return l.ConfigureLoki(settings)
}

// LokiStatus returns the local sink status or its disabled state.
func (l *Logger) LokiStatus() map[string]any {
	var sink *appmetrics.LokiSink
	if l == nil {
		return sink.Status()
	}
	l.mu.Lock()
	sink = l.lokiSink
	l.mu.Unlock()
	return sink.Status()
}

// RemoteLogDroppedEvents returns the combined remote sink queue-drop count.
func (l *Logger) RemoteLogDroppedEvents() uint64 {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	count := l.syslogDroppedBase.Load()
	if l.syslogSink != nil {
		count += l.syslogSink.droppedEvents()
	}
	if l.lokiSink != nil {
		count += l.lokiSink.DroppedEvents()
	}
	return count
}

// ConfigureLevel applies the global log-level threshold to the application
// channels and creates the debug stream only when debug logging is enabled.
func (l *Logger) ConfigureLevel(value string) error {
	level, ok := parseLogLevel(value)
	if !ok {
		return fmt.Errorf("invalid log level %q", value)
	}
	if l == nil {
		return errors.New("logger is required")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.level = level
	for _, writer := range []*levelWriter{l.serverWriter, l.errorWriter, l.schedulerWriter, l.debugWriter} {
		if writer != nil {
			writer.setLevel(level)
		}
	}
	return nil
}

// ConfigureDebug enables or disables the separately configured debug log file.
func (l *Logger) ConfigureDebug(enabled bool) error {
	if l == nil {
		return errors.New("logger is required")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if enabled && l.debugFile == nil {
		path, err := config.ResolveLogPath(l.logDir, l.debugFilename)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return err
		}
		file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			return fmt.Errorf("open %s: %w", l.debugFilename, err)
		}
		l.debugFile = file
		l.debugWriter = &levelWriter{output: io.MultiWriter(os.Stderr, file), threshold: l.level, defaultSeverity: debugLevel, source: "debug"}
		if l.syslogForwardDebug {
			l.debugWriter.syslog = l.syslogSink
		}
		l.Debug.SetOutput(l.debugWriter)
	}
	if !enabled && l.debugFile != nil {
		l.Debug.SetOutput(io.Discard)
		if err := l.debugFile.Close(); err != nil {
			return fmt.Errorf("close %s: %w", l.debugFilename, err)
		}
		l.debugFile = nil
		l.debugWriter = nil
	}
	l.devMode = enabled
	return nil
}

// IncludeAuditUserAgent reports whether the configured audit policy keeps user agents.
func (l *Logger) IncludeAuditUserAgent() bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.auditConfig.IncludeUserAgent
}

func cloneAuditEvents(events map[string]bool) map[string]bool {
	if events == nil {
		return nil
	}
	cloned := make(map[string]bool, len(events))
	for name, enabled := range events {
		cloned[name] = enabled
	}
	return cloned
}

// New opens (or creates) all required log files under logDir and returns a
// Logger. Caller must call Close() when the process exits.
func New(logDir string, devMode bool) (*Logger, error) {
	return NewWithAuditFileMode(logDir, devMode, 0600)
}

// NewWithAuditFileMode opens audit.log with the mode prepared before privilege drop.
func NewWithAuditFileMode(logDir string, devMode bool, auditFileMode os.FileMode) (*Logger, error) {
	return NewWithAuditFileModeAndName(logDir, devMode, auditFileMode, "audit.log")
}

// NewWithAuditFileModeAndName opens the configured audit file with its prepared mode.
func NewWithAuditFileModeAndName(logDir string, devMode bool, auditFileMode os.FileMode, auditFilename string) (*Logger, error) {
	if auditFileMode != 0600 && auditFileMode != 0640 {
		return nil, fmt.Errorf("invalid audit log mode %04o", auditFileMode.Perm())
	}
	if !validAuditFilename(auditFilename) {
		return nil, fmt.Errorf("invalid audit log filename %q", auditFilename)
	}
	if err := os.MkdirAll(logDir, 0755); err != nil {
		return nil, fmt.Errorf("creating log directory: %w", err)
	}

	defaultLevel := infoLevel
	if devMode {
		defaultLevel = debugLevel
	}
	l := &Logger{logDir: logDir, auditFilename: auditFilename, accessFilename: "access.log", serverFilename: "server.log", errorFilename: "error.log", securityFilename: "security.log", debugFilename: "debug.log", devMode: devMode, level: defaultLevel, auditFileMode: auditFileMode, auditConfig: AuditConfig{Enabled: true, Format: "ocsf", IncludeUserAgent: true, Rotate: "daily", Keep: "0"}, accessFormat: "apache", securityFormat: "fail2ban", auditFormat: "ocsf"}

	open := func(name string) (*os.File, error) {
		return os.OpenFile(filepath.Join(logDir, name),
			os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	}

	var err error
	if l.accessFile, err = open("access.log"); err != nil {
		return nil, err
	}
	if l.serverFile, err = open(l.serverFilename); err != nil {
		return nil, err
	}
	if l.errorFile, err = open("error.log"); err != nil {
		return nil, err
	}
	if l.auditFile, err = open(l.auditFilename); err != nil {
		return nil, err
	}
	if err := l.auditFile.Close(); err != nil {
		l.Close()
		return nil, fmt.Errorf("close initial audit log handle: %w", err)
	}
	l.auditFile, err = os.OpenFile(l.auditPath(), os.O_CREATE|os.O_APPEND|os.O_RDWR, auditFileMode)
	if err != nil {
		l.Close()
		return nil, fmt.Errorf("open audit log for verification: %w", err)
	}
	if err := l.auditFile.Chmod(auditFileMode); err != nil {
		l.Close()
		return nil, fmt.Errorf("set audit log permissions: %w", err)
	}
	if l.securityFile, err = open(l.securityFilename); err != nil {
		return nil, err
	}
	if devMode {
		if l.debugFile, err = open(l.debugFilename); err != nil {
			return nil, err
		}
	}

	flags := log.Ldate | log.Ltime | log.LUTC

	l.serverWriter = &levelWriter{output: io.MultiWriter(os.Stderr, l.serverFile), threshold: defaultLevel, defaultSeverity: infoLevel, format: "text", source: "server"}
	l.errorWriter = &levelWriter{output: io.MultiWriter(os.Stderr, l.errorFile), threshold: defaultLevel, defaultSeverity: errorLevel, format: "text", source: "error"}
	l.schedulerWriter = &levelWriter{output: l.serverFile, threshold: defaultLevel, defaultSeverity: infoLevel, source: "server"}
	l.Server = log.New(l.serverWriter, "server ", flags)
	l.Error = log.New(l.errorWriter, "error  ", flags)
	l.Security = log.New(securityLogWriter{logger: l}, "security ", flags)
	l.Scheduler = log.New(l.schedulerWriter, "scheduler ", flags)

	if devMode && l.debugFile != nil {
		l.debugWriter = &levelWriter{output: io.MultiWriter(os.Stderr, l.debugFile), threshold: debugLevel, defaultSeverity: debugLevel, format: "text", source: "debug"}
		l.Debug = log.New(l.debugWriter, "debug  ", flags)
	} else {
		// Discard debug output in production.
		l.Debug = log.New(io.Discard, "", 0)
	}

	// Replace the default stdlib logger so that log.Printf() from third-party
	// packages goes to server.log rather than bare stderr.
	log.SetOutput(l.serverWriter)
	log.SetFlags(flags)
	log.SetPrefix("server ")

	brokenReason, brokenLine, err := l.loadAuditChain()
	if err != nil {
		l.Close()
		return nil, fmt.Errorf("verify audit log: %w", err)
	}
	if brokenReason != "" {
		if _, err := l.AppendAudit(AuditEvent{
			Event:    "security.audit_chain_broken",
			Category: "security",
			Severity: "critical",
			Actor:    AuditActor{Type: "system"},
			Details:  map[string]any{"file": l.auditFilename, "line": brokenLine, "reason": brokenReason},
			Result:   "failure",
		}); err != nil {
			log.Printf("[audit] failed to record chain integrity event: %v", err)
		}
	}

	return l, nil
}

// Access writes a single access log line in Apache common log format.
// Fields: ip - - [time] "METHOD path HTTP/1.1" status bytes
func (l *Logger) Access(ip, method, path, proto string, status, bytes int, duration time.Duration) {
	l.AccessRequest(AccessRequest{RemoteIP: ip, Method: method, Path: path, Protocol: proto, Status: status, Bytes: bytes, Latency: duration, RequestID: "-", UserAgent: "-", Referer: "-"})
}

// AccessRequest writes a request using the currently configured access format.
func (l *Logger) AccessRequest(request AccessRequest) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.accessFile == nil {
		return
	}
	line := formatAccessLine(l.accessFormat, l.accessCustom, request, time.Now())
	_, _ = l.accessFile.WriteString(line)
	if l.syslogSink != nil {
		l.syslogSink.enqueue(syslogEvent{severity: "info", message: strings.TrimSpace(line), msgID: "ACCESS", category: "access"})
	}
	if l.lokiSink != nil {
		l.lokiSink.Enqueue(appmetrics.LokiLogEvent{Time: time.Now().UTC(), Level: "info", Line: line})
	}
}

// HealthCheckFailure records an unsuccessful health endpoint response as an error.
func (l *Logger) HealthCheckFailure(status int, path string) {
	if l == nil || l.Error == nil {
		return
	}
	l.Error.Printf("health check failed status=%d path=%s", status, SanitizeAuditText(path))
}

// AuditActor identifies the principal responsible for an audit event.
type AuditActor struct {
	Type      string `json:"type"`
	ID        string `json:"id,omitempty"`
	IP        string `json:"ip,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
}

// AuditTarget identifies the resource affected by an audit event.
type AuditTarget struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// AuditEvent is the JSON Lines record written to audit.log per AI.md PART 11.
type AuditEvent struct {
	ID       string       `json:"id"`
	Time     string       `json:"time"`
	Event    string       `json:"event"`
	Category string       `json:"category"`
	Severity string       `json:"severity"`
	Actor    AuditActor   `json:"actor"`
	Target   *AuditTarget `json:"target,omitempty"`
	Details  any          `json:"details,omitempty"`
	Result   string       `json:"result"`
	NodeID   string       `json:"node_id,omitempty"`
	Reason   string       `json:"reason,omitempty"`
	Source   string       `json:"source,omitempty"`
	Prev     string       `json:"prev"`
}

// AppendAudit normalizes and appends one structured audit event, synchronizes
// it to disk, and returns the event's ULID for the queryable database mirror.
func (l *Logger) AppendAudit(ev AuditEvent) (string, error) {
	if l.auditFile == nil {
		return "", errors.New("audit log is unavailable")
	}
	now := time.Now().UTC()
	var err error
	ev.ID, err = newAuditULID(now)
	if err != nil {
		return "", fmt.Errorf("generate audit event ID: %w", err)
	}
	ev.Time = auditTime(now, ev.Time)
	ev.Event = firstNonEmpty(ev.Event, "system.event")
	ev.Category = firstNonEmpty(ev.Category, auditCategory(ev.Event))
	l.mu.Lock()
	config := l.auditConfig
	l.mu.Unlock()
	if !config.Enabled || config.Events != nil && !config.Events[ev.Category] {
		return "", nil
	}
	ev.Result = auditResult(ev.Result)
	ev.Severity = firstNonEmpty(ev.Severity, auditSeverity(ev.Event, ev.Result))
	ev.Actor.Type = normalizeActorType(ev.Actor.Type)
	if ev.Actor.Type == "" {
		ev.Actor.Type = "system"
	}
	if ev.Actor.Type == "system" || ev.Actor.Type == "anonymous" {
		ev.Actor.ID = ""
	}
	if config.MaskUsernames {
		ev.Actor.ID = maskAuditUsername(ev.Actor.ID)
	}
	ev.Actor.ID = maskAuditEmail(ev.Actor.ID)
	if !config.IncludeUserAgent {
		ev.Actor.UserAgent = ""
	}
	ev.Actor.UserAgent = maskAuditEmail(ev.Actor.UserAgent)
	if ev.Target != nil {
		target := *ev.Target
		target.ID = maskAuditEmail(target.ID)
		if strings.Contains(strings.ToLower(target.Type), "token") {
			target.ID = auditTokenPattern.ReplaceAllString(target.ID, "xxxxx")
		}
		ev.Target = &target
	}
	if config.MaskUsernames {
		ev.Details = maskAuditUsernameValues(auditDetails(ev.Details))
	} else {
		ev.Details = auditDetails(ev.Details)
	}
	ev.Details = redactAuditValue(ev.Details)
	ev.Reason = maskAuditEmail(ev.Reason)
	ev.Prev = ""

	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.rotateAuditIfDueLocked(now); err != nil {
		return "", fmt.Errorf("rotate audit log before append: %w", err)
	}
	return l.appendAuditLocked(ev)
}

func (l *Logger) appendAuditLocked(ev AuditEvent) (string, error) {
	ev.Prev = l.auditPrev
	data, err := marshalAuditEvent(ev, l.auditFormat, l.auditConfig.ProductVersion, l.auditConfig.PCIEnabled)
	if err != nil {
		return "", fmt.Errorf("encode audit event: %w", err)
	}
	line := append(data, '\n')
	if l.auditNeedsSeparator {
		line = append([]byte{'\n'}, line...)
	}
	written, err := l.auditFile.Write(line)
	if err != nil {
		return "", fmt.Errorf("append audit event: %w", err)
	}
	if written != len(line) {
		return "", io.ErrShortWrite
	}
	if l.syslogSink != nil {
		l.syslogSink.enqueue(syslogEvent{severity: strings.ToLower(ev.Severity), message: strings.TrimSpace(string(data)), msgID: "AUDIT", category: "audit"})
	}
	if l.lokiSink != nil {
		l.lokiSink.Enqueue(appmetrics.LokiLogEvent{Time: time.Now().UTC(), Level: ev.Severity, Line: string(data)})
	}
	l.auditPrev = hashAuditLine(data)
	l.auditNeedsSeparator = false
	if err := l.auditFile.Sync(); err != nil {
		return ev.ID, fmt.Errorf("synchronize audit event: %w", err)
	}
	return ev.ID, nil
}

func newAuditULID(now time.Time) (string, error) {
	var raw [16]byte
	ms := uint64(now.UnixMilli())
	raw[0] = byte(ms >> 40)
	raw[1] = byte(ms >> 32)
	raw[2] = byte(ms >> 24)
	raw[3] = byte(ms >> 16)
	raw[4] = byte(ms >> 8)
	raw[5] = byte(ms)
	if _, err := io.ReadFull(rand.Reader, raw[6:]); err != nil {
		return "", err
	}
	const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	var id [26]byte
	for i := range id {
		value := byte(0)
		firstBit := i*5 - 2
		for bit := 0; bit < 5; bit++ {
			index := firstBit + bit
			value <<= 1
			if index >= 0 {
				value |= (raw[index/8] >> (7 - uint(index%8))) & 1
			}
		}
		id[i] = alphabet[value]
	}
	return string(id[:]), nil
}

func auditTime(now time.Time, provided string) string {
	if parsed, err := time.Parse(time.RFC3339Nano, provided); err == nil {
		now = parsed
	}
	return now.UTC().Format("2006-01-02T15:04:05.000Z")
}

func auditResult(value string) string {
	switch strings.ToLower(value) {
	case "success", "ok":
		return "success"
	case "failure", "denied", "error":
		return "failure"
	default:
		return "failure"
	}
}

// AuditResult normalizes result values for the queryable audit mirror.
func AuditResult(value string) string { return auditResult(value) }

func auditSeverity(event, result string) string {
	if event == "security.audit_chain_broken" || event == "security.breach_detected" || event == "security.brute_force_detected" {
		return "critical"
	}
	if result == "failure" {
		if strings.HasPrefix(event, "security.") {
			return "warn"
		}
		return "error"
	}
	return "info"
}

// AuditSeverity returns the canonical severity for an event and result.
func AuditSeverity(event, result string) string { return auditSeverity(event, result) }

func auditCategory(event string) string {
	lowerEvent := strings.ToLower(event)
	if lowerEvent == "login" || lowerEvent == "logout" || lowerEvent == "auth_failure" || strings.HasPrefix(lowerEvent, "auth.") || strings.HasPrefix(lowerEvent, "admin.login") || strings.HasPrefix(lowerEvent, "user.login") {
		return "authentication"
	}
	switch {
	case strings.HasPrefix(lowerEvent, "config."), strings.Contains(lowerEvent, "settings_changed"), strings.Contains(lowerEvent, "configuration"):
		return "configuration"
	case strings.HasPrefix(lowerEvent, "security."):
		return "security"
	case strings.Contains(lowerEvent, "token"):
		if strings.Contains(lowerEvent, "usage") || strings.Contains(lowerEvent, "used") || strings.Contains(lowerEvent, "validated") {
			return "token_usage"
		}
		return "tokens"
	case strings.HasPrefix(lowerEvent, "admin.") && (strings.Contains(lowerEvent, "created") || strings.Contains(lowerEvent, "deleted") || strings.Contains(lowerEvent, "disabled") || strings.Contains(lowerEvent, "enabled")):
		return "users"
	case strings.Contains(lowerEvent, "user"), strings.Contains(lowerEvent, "invite"):
		return "users"
	case strings.HasPrefix(lowerEvent, "backup."):
		return "backup"
	case strings.HasPrefix(lowerEvent, "cluster."):
		return "cluster"
	}
	return "server"
}

// AuditCategory returns the canonical category for an event.
func AuditCategory(event string) string { return auditCategory(event) }

func normalizeActorType(value string) string {
	switch strings.ToLower(value) {
	case "admin", "administrator", "server_admin":
		return "admin"
	case "user", "regular_user":
		return "user"
	case "anonymous", "system":
		return strings.ToLower(value)
	default:
		return ""
	}
}

func auditDetails(value any) any {
	switch details := value.(type) {
	case nil:
		return nil
	case string:
		parsed := make(map[string]any)
		for _, part := range strings.Split(details, ";") {
			key, item, found := strings.Cut(part, "=")
			if found && key != "" {
				parsed[key] = item
			}
		}
		if len(parsed) > 0 {
			return parsed
		}
		if details != "" {
			return map[string]any{"message": details}
		}
		return nil
	default:
		return details
	}
}

func maskAuditEmail(value string) string {
	return auditEmailPattern.ReplaceAllStringFunc(value, func(address string) string {
		local, domain, found := strings.Cut(address, "@")
		if !found {
			return address
		}
		localRunes := []rune(local)
		if len(localRunes) == 1 {
			local = string(localRunes[0]) + "***"
		} else {
			local = string(localRunes[0]) + "***" + string(localRunes[len(localRunes)-1])
		}
		labels := strings.Split(domain, ".")
		for index := 0; index < len(labels)-1; index++ {
			label := []rune(labels[index])
			if len(label) > 0 {
				labels[index] = string(label[0]) + "***"
			}
		}
		return local + "@" + strings.Join(labels, ".")
	})
}

func maskAuditUsername(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || strings.Contains(value, "@") {
		return value
	}
	return string([]rune(value)[0]) + "***"
}

func maskAuditUsernameValues(value any) any {
	switch item := value.(type) {
	case map[string]any:
		masked := make(map[string]any, len(item))
		for key, nested := range item {
			if strings.Contains(strings.ToLower(key), "username") || strings.Contains(strings.ToLower(key), "user_name") {
				if name, ok := nested.(string); ok {
					masked[key] = maskAuditUsername(name)
					continue
				}
			}
			masked[key] = maskAuditUsernameValues(nested)
		}
		return masked
	case []any:
		masked := make([]any, len(item))
		for index, nested := range item {
			masked[index] = maskAuditUsernameValues(nested)
		}
		return masked
	default:
		return item
	}
}

// SanitizeAuditText masks contact details and credential-like values before
// audit fields are copied into secondary stores or rendered by admin pages.
func SanitizeAuditText(value string) string {
	masked := maskAuditEmail(value)
	masked = auditTokenPattern.ReplaceAllString(masked, "xxxxx")
	return auditSecretPattern.ReplaceAllString(masked, "$1=xxxxx")
}

func redactAuditValue(value any) any {
	switch item := value.(type) {
	case string:
		return SanitizeAuditText(item)
	case map[string]any:
		masked := make(map[string]any, len(item))
		for key, nested := range item {
			if sensitiveAuditKey(key) {
				masked[key] = "xxxxx"
			} else {
				masked[key] = redactAuditValue(nested)
			}
		}
		return masked
	case []any:
		masked := make([]any, len(item))
		for index, nested := range item {
			masked[index] = redactAuditValue(nested)
		}
		return masked
	default:
		return value
	}
}

func sensitiveAuditKey(key string) bool {
	lower := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(key, "-", "_"), " ", "_"))
	if lower == "changed_keys" || lower == "rejected_keys" {
		return false
	}
	for _, term := range []string{"password", "token", "secret", "key", "recovery_key", "private_key", "credential", "authorization"} {
		if strings.Contains(lower, term) {
			return true
		}
	}
	return false
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func hashAuditLine(line []byte) string {
	hash := sha256.Sum256(line)
	return hex.EncodeToString(hash[:])
}

func (l *Logger) loadAuditChain() (string, int, error) {
	anchorPath := l.auditAnchorPath()
	anchorData, anchorErr := os.ReadFile(anchorPath)
	anchorExists := anchorErr == nil
	if anchorErr != nil && !errors.Is(anchorErr, os.ErrNotExist) {
		return "", 0, anchorErr
	}
	anchor := strings.TrimSpace(string(anchorData))
	if anchorExists && (len(anchor) != 64 || strings.ToLower(anchor) != anchor) {
		return "anchor_mismatch", 1, nil
	}
	if !anchorExists {
		anchor = zeroAuditHash
	}
	l.auditStartPrev = anchor
	data, err := os.ReadFile(l.auditPath())
	if err != nil {
		return "", 0, err
	}
	if len(data) == 0 {
		l.auditPrev = anchor
		return "", 0, nil
	}
	brokenReason, brokenLine, lastHash, needsSeparator := verifyAuditBytes(data, anchor, anchorExists)
	l.auditPrev = lastHash
	l.auditNeedsSeparator = needsSeparator
	return brokenReason, brokenLine, nil
}

func verifyAuditBytes(data []byte, startPrev string, anchorExists bool) (string, int, string, bool) {
	if len(data) == 0 {
		return "", 0, startPrev, false
	}
	needsSeparator := data[len(data)-1] != '\n'
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	expected := startPrev
	brokenReason, brokenLine := "", 0
	for index, line := range lines {
		previous, err := auditPreviousHash(line)
		if err != nil {
			brokenReason, brokenLine = "malformed_entry", index+1
			break
		}
		if previous != expected {
			brokenReason, brokenLine = "chain_mismatch", index+1
			if index == 0 && !anchorExists && previous != zeroAuditHash {
				brokenReason = "anchor_missing"
			} else if index == 0 && anchorExists {
				brokenReason = "anchor_mismatch"
			}
			break
		}
		expected = hashAuditLine([]byte(line))
	}
	return brokenReason, brokenLine, hashAuditLine([]byte(lines[len(lines)-1])), needsSeparator
}

func auditPreviousHash(line string) (string, error) {
	if strings.HasPrefix(line, "CEF:0|") {
		for _, field := range strings.Fields(line) {
			if value, ok := strings.CutPrefix(field, "cs1="); ok {
				return strings.ReplaceAll(value, `\\`, `\`), nil
			}
		}
		return "", errors.New("CEF entry has no chain hash")
	}
	var fields struct {
		Unmapped struct {
			Prev string `json:"prev"`
		} `json:"unmapped"`
	}
	if err := json.Unmarshal([]byte(line), &fields); err != nil {
		return "", err
	}
	if fields.Unmapped.Prev == "" {
		return "", errors.New("audit entry has no chain hash")
	}
	return fields.Unmapped.Prev, nil
}

func readAuditFile(file *os.File) ([]byte, error) {
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() == 0 {
		return nil, nil
	}
	data := make([]byte, info.Size())
	if _, err := file.ReadAt(data, 0); err != nil {
		return nil, err
	}
	return data, nil
}

func writeAuditAnchor(logDir, auditFilename, value string) error {
	path := filepath.Join(logDir, auditAnchorName(auditFilename))
	temp, err := os.CreateTemp(logDir, ".audit-anchor-*")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	removeTemp := func() { _ = os.Remove(tempPath) }
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		removeTemp()
		return err
	}
	if _, err := io.WriteString(temp, value+"\n"); err != nil {
		_ = temp.Close()
		removeTemp()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		removeTemp()
		return err
	}
	if err := temp.Close(); err != nil {
		removeTemp()
		return err
	}
	if err := os.Rename(tempPath, path); err != nil {
		removeTemp()
		return err
	}
	directory, err := os.Open(logDir)
	if err != nil {
		return err
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func auditAnchorName(auditFilename string) string {
	return strings.TrimSuffix(auditFilename, filepath.Ext(auditFilename)) + ".anchor"
}

func (l *Logger) auditPath() string { return filepath.Join(l.logDir, l.auditFilename) }

func (l *Logger) auditAnchorPath() string {
	return filepath.Join(l.logDir, auditAnchorName(l.auditFilename))
}

// Audit appends an audit event and logs write failures without blocking the
// operation that produced the event.
func (l *Logger) Audit(ev AuditEvent) {
	if _, err := l.AppendAudit(ev); err != nil {
		log.Printf("[audit] failed to append event %q: %v", ev.Event, err)
	}
}

// SecurityEvent writes a fail2ban-compatible line to security.log.
// Format: TIMESTAMP [LEVEL] Message  (e.g., "Failed login for user foo from 1.2.3.4")
func (l *Logger) SecurityEvent(level, msg string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.securityFile == nil {
		return
	}
	line := formatSecurityLine(l.securityFormat, level, msg, time.Now())
	_, _ = l.securityFile.WriteString(line)
	severity := strings.ToLower(level)
	if severity == "info" {
		severity = "warning"
	}
	if l.syslogSink != nil {
		l.syslogSink.enqueue(syslogEvent{severity: severity, message: strings.TrimSpace(line), msgID: "SECURITY", category: "security"})
	}
	if l.lokiSink != nil {
		l.lokiSink.Enqueue(appmetrics.LokiLogEvent{Time: time.Now().UTC(), Level: severity, Line: line})
	}
}

// Reopen replaces every active log file with a new handle under the same
// directory. Existing handles are closed only after all standard loggers have
// switched outputs, so callers can safely use it after a rotation signal.
func (l *Logger) Reopen() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	closedAudit, err := readAuditFile(l.auditFile)
	if err != nil {
		return fmt.Errorf("read closed audit log before rotation: %w", err)
	}
	closedReason, closedLine, closedHash, _ := verifyAuditBytes(closedAudit, l.auditStartPrev, l.auditStartPrev != zeroAuditHash)
	if len(closedAudit) == 0 {
		closedHash = l.auditPrev
	} else if closedReason == "" && closedHash != l.auditPrev {
		closedReason = "chain_mismatch"
		closedLine = len(strings.Split(strings.TrimSuffix(string(closedAudit), "\n"), "\n"))
	}
	files := make(map[string]*os.File)
	closeOpened := func() {
		for _, file := range files {
			_ = file.Close()
		}
	}
	for _, name := range []string{l.accessFilename, l.serverFilename, l.errorFilename, l.auditFilename, l.securityFilename} {
		flags := os.O_CREATE | os.O_APPEND | os.O_WRONLY
		mode := os.FileMode(0644)
		if name == l.auditFilename {
			flags = os.O_CREATE | os.O_APPEND | os.O_RDWR
			mode = l.auditFileMode
		}
		path, pathErr := config.ResolveLogPath(l.logDir, name)
		if pathErr != nil {
			closeOpened()
			return pathErr
		}
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			closeOpened()
			return err
		}
		file, err := os.OpenFile(path, flags, mode)
		if err != nil {
			closeOpened()
			return fmt.Errorf("reopen %s: %w", name, err)
		}
		files[name] = file
	}
	if err := files[l.auditFilename].Chmod(l.auditFileMode); err != nil {
		closeOpened()
		return fmt.Errorf("set reopened %s permissions: %w", l.auditFilename, err)
	}
	if l.devMode {
		path, err := config.ResolveLogPath(l.logDir, l.debugFilename)
		if err != nil {
			closeOpened()
			return err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			closeOpened()
			return err
		}
		file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			closeOpened()
			return fmt.Errorf("reopen %s: %w", l.debugFilename, err)
		}
		files[l.debugFilename] = file
	}
	auditInfo, err := files[l.auditFilename].Stat()
	if err != nil {
		closeOpened()
		return fmt.Errorf("stat reopened %s: %w", l.auditFilename, err)
	}
	if auditInfo.Size() == 0 && closedHash != zeroAuditHash {
		if err := writeAuditAnchor(l.logDir, l.auditFilename, closedHash); err != nil {
			closeOpened()
			return fmt.Errorf("write audit rotation anchor: %w", err)
		}
	}
	oldFiles := []*os.File{l.accessFile, l.serverFile, l.errorFile, l.auditFile, l.securityFile, l.debugFile}
	l.accessFile, l.serverFile = files[l.accessFilename], files[l.serverFilename]
	l.errorFile, l.auditFile = files[l.errorFilename], files[l.auditFilename]
	l.securityFile, l.debugFile = files[l.securityFilename], files[l.debugFilename]
	l.serverWriter.setOutput(io.MultiWriter(os.Stderr, l.serverFile))
	l.errorWriter.setOutput(io.MultiWriter(os.Stderr, l.errorFile))
	l.schedulerWriter.setOutput(l.serverFile)
	if l.devMode {
		l.debugWriter.setOutput(io.MultiWriter(os.Stderr, l.debugFile))
	}
	if auditInfo.Size() == 0 {
		l.auditPrev = closedHash
		l.auditStartPrev = closedHash
	} else {
		if reason, line, err := l.loadAuditChain(); err != nil {
			log.Printf("[audit] verify reopened %s: %v", l.auditFilename, err)
		} else if reason != "" {
			now := time.Now().UTC()
			id, idErr := newAuditULID(now)
			if idErr != nil {
				log.Printf("[audit] generate chain alert ID: %v", idErr)
			} else if _, appendErr := l.appendAuditLocked(AuditEvent{
				ID:       id,
				Time:     auditTime(now, ""),
				Event:    "security.audit_chain_broken",
				Category: "security",
				Severity: "critical",
				Actor:    AuditActor{Type: "system"},
				Details:  map[string]any{"file": l.auditFilename, "line": line, "reason": reason},
				Result:   "failure",
			}); appendErr != nil {
				log.Printf("[audit] record reopened chain failure: %v", appendErr)
			}
		}
	}
	if closedReason != "" {
		now := time.Now().UTC()
		id, idErr := newAuditULID(now)
		if idErr != nil {
			log.Printf("[audit] generate rotated-chain alert ID: %v", idErr)
		} else if _, appendErr := l.appendAuditLocked(AuditEvent{
			ID:       id,
			Time:     auditTime(now, ""),
			Event:    "security.audit_chain_broken",
			Category: "security",
			Severity: "critical",
			Actor:    AuditActor{Type: "system"},
			Details:  map[string]any{"file": l.auditFilename, "line": closedLine, "reason": closedReason},
			Result:   "failure",
		}); appendErr != nil {
			log.Printf("[audit] record rotated chain failure: %v", appendErr)
		}
	}
	log.SetOutput(io.MultiWriter(os.Stderr, l.serverFile))
	if l.syslogSink != nil {
		for _, writer := range []*levelWriter{l.serverWriter, l.errorWriter, l.schedulerWriter, l.debugWriter} {
			if writer != nil {
				writer.mu.Lock()
				writer.syslog = l.syslogSink
				writer.mu.Unlock()
			}
		}
	}
	for _, file := range oldFiles {
		if file != nil {
			_ = file.Close()
		}
	}
	return nil
}

// Close closes all open log file handles.
func (l *Logger) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, f := range []*os.File{
		l.accessFile, l.serverFile, l.errorFile,
		l.auditFile, l.securityFile, l.debugFile,
	} {
		if f != nil {
			_ = f.Close()
		}
	}
	if l.syslogSink != nil {
		l.syslogSink.close()
		l.syslogSink = nil
	}
	if l.lokiSink != nil {
		l.lokiSink.Close()
		l.lokiSink = nil
	}
}
