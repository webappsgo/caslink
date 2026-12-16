package metrics

import (
	"bufio"
	"crypto/subtle"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	dto "github.com/prometheus/client_model/go"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
)

// Options configures the authenticated metrics services.
type Options struct {
	PrometheusToken      string
	GrafanaToken         string
	LokiToken            string
	AllowUnauthenticated bool
	LogDir               string
	AuditLogFile         string
	LokiMaxEntries       int
	LokiMaxAge           time.Duration
	DurationBuckets      []float64
	SizeBuckets          []float64
	DatabaseStats        func() DatabaseStats
	TokenLookup          func(service string) string
}

// DatabaseStats is the low-cardinality connection-pool snapshot exported by
// the database gauges.
type DatabaseStats struct {
	OpenConnections int
	InUse           int
}

var (
	credentialAssignment = regexp.MustCompile(`(?i)([[:alnum:]_.-]*(?:token|password|secret|api[_-]?key|session|cookie)[[:alnum:]_.-]*[[:space:]]*[=:][[:space:]]*["']?)[^\s,"'&;]+`)
	authorizationHeader  = regexp.MustCompile(`(?i)((?:authorization[[:space:]]*:[[:space:]]*)?(?:bearer|basic)[[:space:]]+)[^\s,"';]+`)
	connectionPassword   = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://[^:/[:space:]]+:)[^@/[:space:]]+(@)`)
	leadingTimestamp     = regexp.MustCompile(`^(?:time=)?([0-9]{4}-[0-9]{2}-[0-9]{2}T[^[:space:]]+|[0-9]{4}/[0-9]{2}/[0-9]{2}[[:space:]][0-9]{2}:[0-9]{2}:[0-9]{2})`)
)

// ServiceHandler dispatches metrics aliases and enforces independent bearer tokens.
func (m *Metrics) ServiceHandler(options Options) http.Handler {
	prometheusHandler := promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{Registry: m.registry})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		service := chi.URLParam(r, "service")
		if service == "" {
			service = "prometheus"
		}
		var token string
		var next http.Handler
		switch service {
		case "prometheus":
			token, next = options.PrometheusToken, prometheusHandler
		case "grafana":
			token, next = options.GrafanaToken, http.HandlerFunc(m.serveGrafana)
		case "loki":
			token, next = options.LokiToken, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { m.serveLoki(w, r, options) })
		default:
			http.NotFound(w, r)
			return
		}
		if options.TokenLookup != nil {
			token = options.TokenLookup(service)
		}
		if !options.AllowUnauthenticated {
			if token == "" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
				http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (m *Metrics) serveGrafana(w http.ResponseWriter, r *http.Request) {
	families, err := m.registry.Gather()
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	panels := make([]map[string]any, 0, len(families))
	for _, family := range families {
		name := family.GetName()
		panelType := "timeseries"
		expression := name
		switch family.GetType() {
		case dto.MetricType_COUNTER:
			expression = "rate(" + name + "[5m])"
		case dto.MetricType_HISTOGRAM:
			expression = "histogram_quantile(0.95, sum by (le) (rate(" + name + "_bucket[5m])))"
		case dto.MetricType_GAUGE:
			panelType = "gauge"
			if strings.Contains(name, "uptime") || strings.Contains(name, "active") || strings.HasSuffix(name, "_info") {
				panelType = "stat"
			}
		}
		panels = append(panels, map[string]any{
			"id": len(panels) + 1, "title": name, "type": panelType,
			"datasource": map[string]any{"type": "prometheus", "uid": "$datasource"},
			"gridPos":    map[string]any{"h": 8, "w": 12, "x": (len(panels) % 2) * 12, "y": (len(panels) / 2) * 8},
			"targets":    []map[string]any{{"refId": "A", "expr": expression, "legendFormat": "{{__name__}}"}},
		})
	}
	dashboard := map[string]any{
		"title": "Caslink Metrics", "uid": "caslink-metrics", "schemaVersion": 42,
		"version": 1, "editable": true, "timezone": "browser", "refresh": "30s", "graphTooltip": 1,
		"panels": panels, "time": map[string]string{"from": "now-1h", "to": "now"},
		"templating":  map[string]any{"list": []map[string]any{{"name": "datasource", "label": "Prometheus", "type": "datasource", "query": "prometheus", "current": map[string]any{"text": "Prometheus", "value": "Prometheus"}, "options": []any{}, "refresh": 1, "regex": "", "hide": 0}}},
		"annotations": map[string]any{"list": []any{}},
	}
	w.Header().Set("Content-Type", "application/json")
	_ = jsonutil.Write(w, dashboard)
}

type lokiValue [2]string

type logEntry struct {
	source string
	time   time.Time
	line   string
}

type lokiStream struct {
	Stream map[string]string `json:"stream"`
	Values []lokiValue       `json:"values"`
}

func (m *Metrics) serveLoki(w http.ResponseWriter, _ *http.Request, options Options) {
	maxEntries := options.LokiMaxEntries
	if maxEntries <= 0 {
		maxEntries = 1000
	}
	maxAge := options.LokiMaxAge
	if maxAge <= 0 {
		maxAge = time.Hour
	}
	cutoff := time.Now().Add(-maxAge)
	entries := make([]logEntry, 0)
	if options.LogDir != "" {
		auditLogFile := options.AuditLogFile
		if auditLogFile == "" {
			auditLogFile = "audit.log"
		}
		for _, name := range []string{"server.log", "error.log", "access.log", auditLogFile, "security.log"} {
			entries = append(entries, readRecentLogEntries(filepath.Join(options.LogDir, name), name, cutoff, maxEntries)...)
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].time.Before(entries[j].time) })
	if len(entries) > maxEntries {
		entries = entries[len(entries)-maxEntries:]
	}
	bySource := make(map[string][]lokiValue)
	for _, entry := range entries {
		bySource[entry.source] = append(bySource[entry.source], lokiValue{strconv.FormatInt(entry.time.UnixNano(), 10), entry.line})
	}
	sources := make([]string, 0, len(bySource))
	for source := range bySource {
		sources = append(sources, source)
	}
	sort.Strings(sources)
	streams := make([]lokiStream, 0, len(sources))
	for _, source := range sources {
		streams = append(streams, lokiStream{Stream: map[string]string{"app": "caslink", "source": source}, Values: bySource[source]})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = jsonutil.Write(w, map[string]any{"streams": streams})
}

func readRecentLogEntries(path, source string, cutoff time.Time, maxEntries int) []logEntry {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil
	}
	modified := info.ModTime()
	entries := make([]logEntry, 0, maxEntries)
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	for scanner.Scan() {
		line := scrubLogCredentials(scanner.Text())
		if line == "" {
			continue
		}
		timestamp := parseLogTimestamp(line)
		if timestamp.IsZero() {
			timestamp = modified
		}
		if timestamp.Before(cutoff) {
			continue
		}
		entries = append(entries, logEntry{source: source, time: timestamp, line: line})
		if len(entries) > maxEntries {
			copy(entries, entries[len(entries)-maxEntries:])
			entries = entries[:maxEntries]
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].time.Before(entries[j].time) })
	return entries
}

func parseLogTimestamp(line string) time.Time {
	match := leadingTimestamp.FindStringSubmatch(line)
	if len(match) != 2 {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339Nano, "2006/01/02 15:04:05"} {
		if parsed, err := time.Parse(layout, match[1]); err == nil {
			return parsed
		}
	}
	return time.Time{}
}

func scrubLogCredentials(line string) string {
	line = authorizationHeader.ReplaceAllString(line, "${1}xxxxx")
	line = credentialAssignment.ReplaceAllString(line, "${1}xxxxx")
	line = connectionPassword.ReplaceAllString(line, "${1}xxxxx${2}")
	return strings.TrimSpace(line)
}
