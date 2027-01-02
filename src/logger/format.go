package logger

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/config"
)

var sampleCustomVariable = regexp.MustCompile(`\{([^{}]+)\}`)

// AccessRequest contains the non-secret fields available to access formats.
type AccessRequest struct {
	Time       time.Time
	RemoteIP   string
	Method     string
	Path       string
	Query      string
	Protocol   string
	Status     int
	Bytes      int
	Latency    time.Duration
	RequestID  string
	UserAgent  string
	Referer    string
	FQDN       string
	TLSVersion string
	Country    string
	ASN        string
}

// ConfigureLogFormats applies validated format settings without reopening or
// writing to any configured sink.
func (l *Logger) ConfigureLogFormats(settings config.LogsConfig) error {
	if l == nil {
		return fmt.Errorf("logger is required")
	}
	return l.ConfigureLogFormatsAt(settings, filepath.Join(filepath.Dir(l.logDir), "ssl"))
}

// ConfigureLogFormatsAt applies formats and remote syslog using files in sslDir.
func (l *Logger) ConfigureLogFormatsAt(settings config.LogsConfig, sslDir string) error {
	if l == nil {
		return fmt.Errorf("logger is required")
	}
	access := firstConfigured(settings.Access.Type, "apache")
	server := firstConfigured(settings.Server.Type, "text")
	errorFormat := firstConfigured(settings.Error.Type, "text")
	security := firstConfigured(settings.Security.Type, "fail2ban")
	debug := firstConfigured(settings.Debug.Format, "text")
	if err := config.ValidateLogFormat("access", access); err != nil {
		return err
	}
	if err := config.ValidateLogFormat("server", server); err != nil {
		return err
	}
	if err := config.ValidateLogFormat("error", errorFormat); err != nil {
		return err
	}
	if err := config.ValidateLogFormat("security", security); err != nil {
		return err
	}
	if err := config.ValidateLogFormat("debug", debug); err != nil {
		return err
	}
	if settings.Access.Custom != "" {
		if err := config.ValidateCustomLogFormat(settings.Access.Custom); err != nil {
			return err
		}
	}
	if settings.Custom != "" {
		if err := config.ValidateCustomLogFormat(settings.Custom); err != nil {
			return err
		}
	}
	accessFilename := configuredLogFilename(settings.Access.File, "access.log")
	serverFilename := configuredLogFilename(settings.Server.File, "server.log")
	errorFilename := configuredLogFilename(settings.Error.File, "error.log")
	securityFilename := configuredLogFilename(settings.Security.File, "security.log")
	debugFilename := configuredLogFilename(settings.Debug.File, "debug.log")
	for _, name := range []string{accessFilename, serverFilename, errorFilename, securityFilename, debugFilename} {
		if !config.ValidLogFileName(name) {
			return fmt.Errorf("log filenames must be simple filenames")
		}
	}
	seenFiles := map[string]bool{l.auditFilename: true}
	for _, name := range []string{accessFilename, serverFilename, errorFilename, securityFilename, debugFilename} {
		if seenFiles[name] {
			return fmt.Errorf("log filenames must be unique")
		}
		seenFiles[name] = true
	}
	nextSyslog, err := newRemoteSyslogSink(settings.Syslog, sslDir)
	if err != nil {
		return err
	}
	opened := make([]*os.File, 0, 5)
	openConfigured := func(name string, current *os.File, currentName string) (*os.File, error) {
		if name == currentName {
			return current, nil
		}
		path, pathErr := config.ResolveLogPath(l.logDir, name)
		if pathErr != nil {
			return nil, pathErr
		}
		if mkdirErr := os.MkdirAll(filepath.Dir(path), 0755); mkdirErr != nil {
			return nil, mkdirErr
		}
		file, openErr := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
		if openErr == nil {
			opened = append(opened, file)
		}
		return file, openErr
	}
	l.mu.Lock()
	newAccess, err := openConfigured(accessFilename, l.accessFile, l.accessFilename)
	if err != nil {
		l.mu.Unlock()
		if nextSyslog != nil {
			nextSyslog.close()
		}
		return fmt.Errorf("open access log: %w", err)
	}
	newError, err := openConfigured(errorFilename, l.errorFile, l.errorFilename)
	if err != nil {
		l.mu.Unlock()
		for _, file := range opened {
			_ = file.Close()
		}
		if nextSyslog != nil {
			nextSyslog.close()
		}
		return fmt.Errorf("open error log: %w", err)
	}
	newServer, err := openConfigured(serverFilename, l.serverFile, l.serverFilename)
	if err != nil {
		l.mu.Unlock()
		for _, file := range opened {
			_ = file.Close()
		}
		if nextSyslog != nil {
			nextSyslog.close()
		}
		return fmt.Errorf("open server log: %w", err)
	}
	newSecurity, err := openConfigured(securityFilename, l.securityFile, l.securityFilename)
	if err != nil {
		l.mu.Unlock()
		for _, file := range opened {
			_ = file.Close()
		}
		if nextSyslog != nil {
			nextSyslog.close()
		}
		return fmt.Errorf("open security log: %w", err)
	}
	newDebug, err := openConfigured(debugFilename, l.debugFile, l.debugFilename)
	if err != nil {
		l.mu.Unlock()
		for _, file := range opened {
			_ = file.Close()
		}
		if nextSyslog != nil {
			nextSyslog.close()
		}
		return fmt.Errorf("open debug log: %w", err)
	}
	oldAccess, oldServer, oldError, oldSecurity, oldDebug := l.accessFile, l.serverFile, l.errorFile, l.securityFile, l.debugFile
	l.accessFile, l.serverFile, l.errorFile, l.securityFile, l.debugFile = newAccess, newServer, newError, newSecurity, newDebug
	l.accessFilename, l.serverFilename, l.errorFilename, l.securityFilename, l.debugFilename = accessFilename, serverFilename, errorFilename, securityFilename, debugFilename
	log.SetOutput(io.MultiWriter(os.Stderr, newServer))
	if l.serverWriter != nil {
		l.serverWriter.setOutput(io.MultiWriter(os.Stderr, newServer))
	}
	if l.schedulerWriter != nil {
		l.schedulerWriter.setOutput(newServer)
	}
	if l.errorWriter != nil {
		l.errorWriter.setOutput(io.MultiWriter(os.Stderr, newError))
	}
	l.mu.Unlock()
	for _, pair := range [][2]*os.File{{oldAccess, newAccess}, {oldServer, newServer}, {oldError, newError}, {oldSecurity, newSecurity}, {oldDebug, newDebug}} {
		if pair[0] != nil && pair[0] != pair[1] {
			_ = pair[0].Close()
		}
	}
	l.mu.Lock()
	if nextSyslog != nil {
		nextSyslog.setRedactions(l.syslogRedactions)
	}
	oldSyslog := l.syslogSink
	if oldSyslog != nil {
		l.syslogDroppedBase.Add(oldSyslog.droppedEvents())
	}
	l.syslogSink = nextSyslog
	l.syslogForwardDebug = settings.Syslog.ForwardDebug
	l.accessFormat = access
	l.accessCustom = firstConfigured(settings.Access.Custom, settings.Custom)
	l.securityFormat = security
	if l.serverWriter != nil {
		l.serverWriter.setFormat(server)
	}
	if l.errorWriter != nil {
		l.errorWriter.setFormat(errorFormat)
	}
	if l.debugWriter != nil {
		l.debugWriter.setFormat(debug)
		if nextSyslog != nil && settings.Syslog.ForwardDebug {
			l.debugWriter.setSyslog(nextSyslog)
		} else {
			l.debugWriter.setSyslog(nil)
		}
	}
	for _, writer := range []*levelWriter{l.serverWriter, l.schedulerWriter} {
		if writer != nil {
			writer.setFormat(server)
		}
	}
	for _, writer := range []*levelWriter{l.serverWriter, l.schedulerWriter} {
		if writer != nil {
			writer.setFormat(server)
		}
	}
	for _, writer := range []*levelWriter{l.serverWriter, l.errorWriter, l.schedulerWriter} {
		if writer != nil {
			writer.setSyslog(nextSyslog)
		}
	}
	l.mu.Unlock()
	if oldSyslog != nil {
		oldSyslog.close()
	}
	return nil
}

func firstConfigured(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return strings.TrimSpace(value)
}

func configuredLogFilename(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return strings.TrimSpace(value)
}

// SyslogDroppedEvents reports events dropped because the bounded remote queue
// was full. Metrics scrapers can expose this monotonic counter.
func (l *Logger) SyslogDroppedEvents() uint64 {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	sink := l.syslogSink
	return l.syslogDroppedBase.Load() + sink.droppedEvents()
}

func formatAccessLine(format, custom string, request AccessRequest, now time.Time) string {
	if request.Time.IsZero() {
		request.Time = now
	}
	if request.RequestID == "" {
		request.RequestID = "-"
	}
	if request.Referer == "" {
		request.Referer = "-"
	}
	if request.UserAgent == "" {
		request.UserAgent = "-"
	}
	if request.Protocol == "" {
		request.Protocol = "HTTP/1.1"
	}
	stamp := request.Time.UTC()
	timeText := stamp.Format("02/Jan/2006:15:04:05 -0700")
	path := accessField(request.Path)
	requestLine := accessField(request.Method) + " " + path + " " + accessField(request.Protocol)
	switch format {
	case "nginx":
		return fmt.Sprintf("%s - - [%s] %s %d %d %s %s %s\n", accessField(request.RemoteIP), timeText, quoteAccess(requestLine), request.Status, request.Bytes, quoteAccess(request.Referer), quoteAccess(request.UserAgent), quoteAccess(request.RequestID))
	case "apache_common":
		return fmt.Sprintf("%s - - [%s] %s %d %d %s\n", accessField(request.RemoteIP), timeText, quoteAccess(requestLine), request.Status, request.Bytes, quoteAccess(request.RequestID))
	case "json":
		encoded, _ := json.Marshal(map[string]any{
			"ip": request.RemoteIP, "time": stamp.Format(time.RFC3339), "method": request.Method,
			"path": path, "status": request.Status, "size": request.Bytes, "ua": request.UserAgent,
			"referer": request.Referer, "request_id": request.RequestID,
		})
		return string(encoded) + "\n"
	case "custom":
		values := map[string]string{
			"time": stamp.Format("15:04:05"), "date": stamp.Format("2006-01-02"), "datetime": stamp.Format(time.RFC3339),
			"remote_ip": request.RemoteIP, "method": request.Method, "path": request.Path, "query": request.Query,
			"status": fmt.Sprint(request.Status), "bytes": fmt.Sprint(request.Bytes), "latency": request.Latency.String(),
			"latency_ms": fmt.Sprint(request.Latency.Milliseconds()), "user_agent": request.UserAgent, "referer": request.Referer,
			"request_id": request.RequestID, "fqdn": request.FQDN, "protocol": request.Protocol,
			"tls_version": request.TLSVersion, "country": request.Country, "asn": request.ASN,
		}
		line := sampleCustomVariable.ReplaceAllStringFunc(custom, func(variable string) string {
			return accessField(values[strings.Trim(variable, "{}")])
		})
		if !strings.Contains(custom, "{request_id}") {
			line += " request_id=" + accessField(request.RequestID)
		}
		return line + "\n"
	default:
		return fmt.Sprintf("%s - - [%s] %s %d %d %s %s %s\n", accessField(request.RemoteIP), timeText, quoteAccess(requestLine), request.Status, request.Bytes, quoteAccess(request.Referer), quoteAccess(request.UserAgent), quoteAccess(request.RequestID))
	}
}

func accessField(value string) string {
	value = strings.ReplaceAll(value, "\\", "\\\\")
	value = strings.ReplaceAll(value, "\r", "\\r")
	value = strings.ReplaceAll(value, "\n", "\\n")
	return value
}

func quoteAccess(value string) string {
	return `"` + strings.ReplaceAll(accessField(value), `"`, `\\"`) + `"`
}

func formatSecurityLine(format, level, message string, now time.Time) string {
	stamp := now.UTC().Format(time.RFC3339)
	switch format {
	case "syslog":
		return fmt.Sprintf("<12>1 %s caslink caslink - - - %s\n", stamp, accessField(message))
	case "cef":
		return "CEF:0|caslink|caslink|1|security.event|" + strings.ReplaceAll(accessField(message), "|", "\\|") + "|5|\n"
	case "json":
		encoded, _ := json.Marshal(map[string]string{"time": stamp, "level": strings.ToLower(level), "message": accessField(message)})
		return string(encoded) + "\n"
	case "text":
		return stamp + " [" + strings.ToUpper(level) + "] " + accessField(message) + "\n"
	default:
		return stamp + " [security] " + accessField(message) + "\n"
	}
}

// RenderSampleLog renders one fixed example without opening a log file or
// contacting a configured sink.
func RenderSampleLog(kind, format, custom string) (string, error) {
	if err := config.ValidateLogFormat(kind, format); err != nil {
		return "", err
	}
	if format == "custom" {
		if kind != "access" {
			return "", fmt.Errorf("custom format is only supported for access logs")
		}
		if err := config.ValidateCustomLogFormat(custom); err != nil {
			return "", err
		}
	}
	stamp := time.Date(2024, time.October, 10, 13, 55, 36, 0, time.UTC)
	switch kind {
	case "access":
		return renderAccessSample(format, custom, stamp), nil
	case "security":
		return renderSecuritySample(format, stamp), nil
	case "server", "debug":
		return renderApplicationSample(format, stamp), nil
	case "error":
		return renderErrorSample(format), nil
	case "audit":
		return renderAuditSample(format), nil
	default:
		return "", fmt.Errorf("unknown log kind")
	}
}

func renderAccessSample(format, custom string, stamp time.Time) string {
	const (
		ip      = "192.0.2.1"
		method  = "GET"
		path    = "/sample"
		proto   = "HTTP/1.1"
		request = "00000000-0000-4000-8000-000000000001"
	)
	switch format {
	case "apache":
		return fmt.Sprintf(`%s - - [%s] "%s %s %s" 200 1234 "-" "Caslink sample" "%s"`, ip, stamp.Format("02/Jan/2006:15:04:05 -0700"), method, path, proto, request)
	case "nginx":
		return fmt.Sprintf(`%s - - [%s] "%s %s %s" 200 1234 "-" "Caslink sample" "%s"`, ip, stamp.Format("02/Jan/2006:15:04:05 -0700"), method, path, proto, request)
	case "apache_common":
		return fmt.Sprintf(`%s - - [%s] "%s %s %s" 200 1234 "%s"`, ip, stamp.Format("02/Jan/2006:15:04:05 -0700"), method, path, proto, request)
	case "json":
		data := map[string]any{"ip": ip, "time": stamp.Format(time.RFC3339), "method": method, "path": path, "status": 200, "size": 1234, "ua": "Caslink sample", "request_id": request}
		encoded, _ := json.Marshal(data)
		return string(encoded)
	case "custom":
		values := map[string]string{
			"time": stamp.Format("15:04:05"), "date": stamp.Format("2006-01-02"), "datetime": stamp.Format(time.RFC3339),
			"remote_ip": ip, "method": method, "path": path, "query": "", "status": "200", "bytes": "1234",
			"latency": "12ms", "latency_ms": "12", "user_agent": "Caslink sample", "referer": "-", "request_id": request,
			"fqdn": "caslink.example.test", "protocol": proto, "tls_version": "-", "country": "ZZ", "asn": "0",
		}
		line := sampleCustomVariable.ReplaceAllStringFunc(custom, func(variable string) string {
			name := strings.Trim(variable, "{}")
			return values[name]
		})
		if !strings.Contains(custom, "{request_id}") {
			line += " request_id=" + request
		}
		return line
	default:
		return ""
	}
}

func renderSecuritySample(format string, stamp time.Time) string {
	const message = "Failed login attempt from 192.0.2.1 for user sample"
	switch format {
	case "fail2ban":
		return stamp.Format(time.RFC3339) + " [security] " + message
	case "syslog":
		return fmt.Sprintf("<12>1 %s caslink caslink - - - %s", stamp.Format(time.RFC3339), message)
	case "cef":
		return "CEF:0|caslink|caslink|1|auth.failure|Failed login attempt|5|src=192.0.2.1 suser=sample"
	case "json":
		encoded, _ := json.Marshal(map[string]any{"time": stamp.Format(time.RFC3339), "level": "security", "event": "authentication.failed", "remote_ip": "192.0.2.1", "message": message})
		return string(encoded)
	case "text":
		return stamp.Format(time.RFC3339) + " [SECURITY] " + message
	default:
		return ""
	}
}

func renderApplicationSample(format string, stamp time.Time) string {
	if format == "json" {
		encoded, _ := json.Marshal(map[string]any{"time": stamp.Format(time.RFC3339), "level": "INFO", "msg": "Server started on :8080"})
		return string(encoded)
	}
	return stamp.Format(time.RFC3339) + " [INFO] Server started on :8080"
}

func renderErrorSample(format string) string {
	stamp := time.Date(2024, time.October, 10, 13, 55, 40, 0, time.FixedZone("EDT", -4*60*60))
	if format == "json" {
		encoded, _ := json.Marshal(map[string]any{
			"time": "2024-10-10T13:55:40Z", "level": "ERROR",
			"msg": "Database connection failed", "error": "timeout",
		})
		return string(encoded)
	}
	return stamp.Format(time.RFC3339) + " [ERROR] Database connection failed: timeout"
}

func renderAuditSample(format string) string {
	line, _ := marshalAuditEvent(AuditEvent{
		ID: "01JHZQ8M3K5N7P9R2T4V6W8X0Y", Time: "2025-01-15T10:30:00.123Z",
		Event: "admin.login", Category: "authentication", Severity: "info",
		Actor:   AuditActor{Type: "admin", ID: "steward", UserAgent: "Caslink sample"},
		Details: map[string]any{"mfa_used": true}, Result: "success", Source: "web", NodeID: "node-1", Prev: strings.Repeat("0", 64),
	}, format, "1.0.0", false)
	return string(line)
}
