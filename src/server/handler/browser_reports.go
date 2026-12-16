package handler

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/logger"
)

const browserReportMaxBody = 1 << 20

var (
	reportSensitiveValueRE = regexp.MustCompile(`(?i)(token|session|code|key|password|secret|auth|pwd|api_key|apikey|access_token|refresh_token)([=/:-])[^/?&#\s]+`)
	reportInternalIPRE     = regexp.MustCompile(`(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|127\.|169\.254\.)[^\s/:]*`)
	reportPathRE           = regexp.MustCompile(`([A-Za-z]:)?/([^\s/:]+/)*[^\s/:]+`)
)

var reportFields = map[string]map[string]struct{}{
	"csp":          fields("document-uri referrer blocked-uri effective-directive violated-directive original-policy disposition script-sample source-file line-number column-number status-code sample"),
	"nel":          fields("url referrer user_agent server_ip protocol method status_code elapsed_time type phase sampling_fraction failed"),
	"deprecation":  fields("type age url user_agent body id anticipatedRemoval message sourceFile lineNumber columnNumber sample"),
	"intervention": fields("type age url user_agent body id message sourceFile lineNumber columnNumber"),
	"crash":        fields("type age url user_agent body crashId message"),
	"error":        fields("message source lineno colno stack"),
	"default":      fields("type age url user_agent body id anticipatedRemoval message sourceFile lineNumber columnNumber sample crashId document-uri referrer blocked-uri effective-directive violated-directive original-policy disposition script-sample source-file line-number column-number status-code server_ip protocol method status_code elapsed_time phase sampling_fraction failed"),
}

var reportEnvelopeFields = fields("type age url user_agent body")

// BrowserReportHandler accepts anonymous Reporting API payloads and writes
// only allow-listed, sanitized fields to the designated operational log.
type BrowserReportHandler struct {
	mu             sync.Mutex
	securityLogger *logger.Logger
	serverLogger   *log.Logger
	rateLimit      int
	cspSampleRate  float64
	hashReportIPs  bool
	ipHashSalt     []byte
	requestsByIP   map[string][]time.Time
	now            func() time.Time
	sample         func() float64
}

// NewBrowserReportHandler creates an intake handler with AI.md's default
// per-IP limit and privacy-preserving IP hashing enabled.
func NewBrowserReportHandler(logs *logger.Logger) *BrowserReportHandler {
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		salt = nil
	}
	var securityLogger *logger.Logger
	var serverLogger *log.Logger
	if logs != nil {
		securityLogger = logs
		serverLogger = logs.Server
	}
	return &BrowserReportHandler{
		securityLogger: securityLogger,
		serverLogger:   serverLogger,
		rateLimit:      60,
		cspSampleRate:  1,
		hashReportIPs:  true,
		ipHashSalt:     salt,
		requestsByIP:   make(map[string][]time.Time),
		now:            time.Now,
		sample:         randomSample,
	}
}

// SetPolicy applies the configurable CSP sampling rate, other-report rate
// limit, IP-hashing preference, and stable secret used for daily IP hashes.
func (h *BrowserReportHandler) SetPolicy(cspSampleRate float64, rateLimit int, hashReportIPs bool, salt []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if cspSampleRate < 0 {
		cspSampleRate = 0
	}
	if cspSampleRate > 1 {
		cspSampleRate = 1
	}
	h.cspSampleRate = cspSampleRate
	if rateLimit > 0 {
		h.rateLimit = rateLimit
	}
	h.hashReportIPs = hashReportIPs
	if len(salt) > 0 {
		h.ipHashSalt = append([]byte(nil), salt...)
	}
}

// ServeHTTP ingests a report name mounted below the canonical reports path.
func (h *BrowserReportHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	name := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "name")))
	allow, known := reportFields[name]
	if !known {
		http.NotFound(w, r)
		return
	}
	contentType := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	if !validReportContentType(name, contentType) {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	if !h.allowRequest(clientIP(r)) {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, browserReportMaxBody)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	reports, err := decodeReports(name, contentType, body)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	if name == "csp" && h.randomSample() >= h.currentSampleRate() {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	for _, report := range reports {
		safe := sanitizeReport(name, report, allow)
		encoded, marshalErr := json.Marshal(safe)
		if marshalErr != nil {
			continue
		}
		ip := h.loggedIP(clientIP(r))
		line := fmt.Sprintf("report_type=%s source_ip=%q user_agent=%q payload=%s", name, ip, r.UserAgent(), encoded)
		if name == "csp" || name == "nel" || name == "error" {
			if h.securityLogger != nil {
				h.securityLogger.SecurityEvent("INFO", "security.browser_report "+line)
			}
		} else if h.serverLogger != nil {
			h.serverLogger.Printf("server.browser_report %s", line)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func validReportContentType(name, contentType string) bool {
	switch name {
	case "csp":
		return contentType == "application/csp-report" || contentType == "application/reports+json"
	case "nel", "deprecation", "intervention", "crash", "default":
		return contentType == "application/reports+json"
	case "error":
		return contentType == "application/json"
	default:
		return false
	}
}

func decodeReports(name, contentType string, body []byte) ([]map[string]any, error) {
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil, fmt.Errorf("empty report body")
	}
	if name == "error" {
		var report map[string]any
		if err := json.Unmarshal(body, &report); err != nil || report == nil {
			return nil, fmt.Errorf("invalid error report")
		}
		return []map[string]any{report}, nil
	}
	if contentType == "application/csp-report" {
		var envelope struct {
			Report map[string]any `json:"csp-report"`
		}
		if err := json.Unmarshal(body, &envelope); err != nil || envelope.Report == nil {
			return nil, fmt.Errorf("invalid legacy csp report")
		}
		return []map[string]any{envelope.Report}, nil
	}
	var reports []map[string]any
	if err := json.Unmarshal(body, &reports); err != nil || reports == nil {
		return nil, fmt.Errorf("invalid reporting api batch")
	}
	return reports, nil
}

func sanitizeReport(name string, report map[string]any, allow map[string]struct{}) map[string]any {
	if name == "error" {
		return sanitizeAllowed(report, allow)
	}
	if body, ok := report["body"].(map[string]any); ok {
		safe := sanitizeAllowed(report, reportEnvelopeFields)
		safe["body"] = sanitizeAllowed(body, allow)
		return safe
	}
	return sanitizeAllowed(report, allow)
}

func sanitizeAllowed(values map[string]any, allow map[string]struct{}) map[string]any {
	safe := make(map[string]any, len(values))
	for key, value := range values {
		if _, ok := allow[key]; !ok {
			continue
		}
		switch typed := value.(type) {
		case string:
			safe[key] = sanitizeReportString(key, typed)
		case float64, bool, int, int64, uint64, nil:
			safe[key] = typed
		case map[string]any:
			safe[key] = sanitizeAllowed(typed, allow)
		case []any:
			items := make([]any, 0, len(typed))
			for _, item := range typed {
				if object, ok := item.(map[string]any); ok {
					items = append(items, sanitizeAllowed(object, allow))
				}
			}
			safe[key] = items
		}
	}
	return safe
}

func sanitizeReportString(key, value string) string {
	lower := strings.ToLower(key)
	if lower == "url" || strings.HasSuffix(lower, "-uri") || lower == "referrer" || lower == "source-file" || lower == "sourcefile" || lower == "source" {
		value = reportInternalIPRE.ReplaceAllString(value, "redacted")
		if parsed, err := url.Parse(value); err == nil {
			parsed.RawQuery = ""
			parsed.ForceQuery = false
			parsed.Fragment = ""
			value = parsed.String()
		} else {
			value = reportPathRE.ReplaceAllString(value, "[path]")
		}
		value = reportSensitiveValueRE.ReplaceAllString(value, "$1=[redacted]")
		value = truncate(value, 256)
	} else if strings.Contains(lower, "stack") {
		value = reportPathRE.ReplaceAllString(value, "[path]")
		value = truncate(value, 2048)
	} else if lower == "user_agent" {
		return value
	} else {
		value = reportInternalIPRE.ReplaceAllString(value, "redacted")
		value = reportPathRE.ReplaceAllString(value, "[path]")
		value = truncate(value, 200)
	}
	return value
}

func (h *BrowserReportHandler) allowRequest(ip string) bool {
	now := h.now()
	h.mu.Lock()
	defer h.mu.Unlock()
	cutoff := now.Add(-time.Minute)
	if _, exists := h.requestsByIP[ip]; !exists && len(h.requestsByIP) >= 10000 {
		for key, bucket := range h.requestsByIP {
			if len(bucket) == 0 || !bucket[len(bucket)-1].After(cutoff) {
				delete(h.requestsByIP, key)
			}
		}
		if len(h.requestsByIP) >= 10000 {
			return false
		}
	}
	requests := h.requestsByIP[ip][:0]
	for _, requestTime := range h.requestsByIP[ip] {
		if requestTime.After(cutoff) {
			requests = append(requests, requestTime)
		}
	}
	if len(requests) >= h.rateLimit {
		h.requestsByIP[ip] = requests
		return false
	}
	h.requestsByIP[ip] = append(requests, now)
	return true
}

func (h *BrowserReportHandler) currentSampleRate() float64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cspSampleRate
}

func (h *BrowserReportHandler) loggedIP(ip string) string {
	h.mu.Lock()
	hashEnabled := h.hashReportIPs
	salt := append([]byte(nil), h.ipHashSalt...)
	h.mu.Unlock()
	if !hashEnabled {
		return ip
	}
	if len(salt) == 0 {
		return "[redacted]"
	}
	mac := hmac.New(sha256.New, salt)
	_, _ = io.WriteString(mac, h.now().UTC().Format("2006-01-02"))
	_, _ = io.WriteString(mac, ":")
	_, _ = io.WriteString(mac, ip)
	return hex.EncodeToString(mac.Sum(nil))
}

func (h *BrowserReportHandler) randomSample() float64 {
	h.mu.Lock()
	sample := h.sample
	h.mu.Unlock()
	return sample()
}

func clientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	if r.RemoteAddr != "" {
		return r.RemoteAddr
	}
	return "unknown"
}

func fields(names string) map[string]struct{} {
	result := make(map[string]struct{})
	for _, name := range strings.Fields(names) {
		result[name] = struct{}{}
	}
	return result
}

func truncate(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	return value[:limit]
}

func randomSample() float64 {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return 0
	}
	return float64(binary.BigEndian.Uint64(raw[:])>>11) / (1 << 53)
}
