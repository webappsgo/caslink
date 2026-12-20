package metrics

import (
	"crypto/subtle"
	"net/http"
	"regexp"
	"strings"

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
	DurationBuckets      []float64
	SizeBuckets          []float64
	DatabaseStats        func() DatabaseStats
	SyslogDroppedEvents  func() float64
	LokiStatus           func() map[string]any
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

func (m *Metrics) serveLoki(w http.ResponseWriter, _ *http.Request, options Options) {
	status := map[string]any{"enabled": false, "state": "disabled", "queue_depth": 0, "last_success_at": nil, "last_failure_code": nil}
	if options.LokiStatus != nil {
		status = options.LokiStatus()
	}
	w.Header().Set("Content-Type", "application/json")
	_ = jsonutil.Write(w, status)
}

func scrubLogCredentials(line string) string {
	line = authorizationHeader.ReplaceAllString(line, "${1}xxxxx")
	line = credentialAssignment.ReplaceAllString(line, "${1}xxxxx")
	line = connectionPassword.ReplaceAllString(line, "${1}xxxxx${2}")
	return strings.TrimSpace(line)
}
