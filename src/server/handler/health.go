package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	commonformat "github.com/webappsgo/caslink/src/common/format"
	"github.com/webappsgo/caslink/src/common/httputil"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
	i2psvc "github.com/webappsgo/caslink/src/server/service/i2p"
	"github.com/webappsgo/caslink/src/server/store"
	apktor "github.com/webappsgo/caslink/src/tor"
)

var startTime = time.Now()

// HealthResponse is the canonical /api/v1/server/healthz JSON shape (AI.md PART 13).
type HealthResponse struct {
	Project         ProjectInfo      `json:"project"`
	Status          string           `json:"status"`
	PendingRestart  bool             `json:"pending_restart,omitempty"`
	RestartReason   []string         `json:"restart_reason,omitempty"`
	DegradedReasons []string         `json:"degraded_reasons,omitempty"`
	Maintenance     *MaintenanceInfo `json:"maintenance,omitempty"`
	Version         string           `json:"version"`
	GoVersion       string           `json:"go_version"`
	Build           BuildInfo        `json:"build"`
	Uptime          string           `json:"uptime"`
	Mode            string           `json:"mode"`
	Timestamp       time.Time        `json:"timestamp"`
	Cluster         ClusterInfo      `json:"cluster"`
	Features        FeaturesInfo     `json:"features"`
	Checks          ChecksInfo       `json:"checks"`
	Stats           StatsInfo        `json:"stats"`
}

type healthResponseJSON HealthResponse

func (h HealthResponse) MarshalJSON() ([]byte, error) {
	h.Timestamp = h.Timestamp.UTC().Truncate(time.Second)
	h.Build.Date = healthTimestamp(h.Build.Date)
	if h.Maintenance != nil {
		maintenance := *h.Maintenance
		maintenance.Since = maintenance.Since.UTC().Truncate(time.Second)
		if maintenance.SelfHealing.LastAttempt != nil {
			last := maintenance.SelfHealing.LastAttempt.UTC().Truncate(time.Second)
			maintenance.SelfHealing.LastAttempt = &last
		}
		if maintenance.SelfHealing.NextAttempt != nil {
			next := maintenance.SelfHealing.NextAttempt.UTC().Truncate(time.Second)
			maintenance.SelfHealing.NextAttempt = &next
		}
		h.Maintenance = &maintenance
	}
	return json.Marshal(healthResponseJSON(h))
}

// ProjectInfo holds the project identity fields.
type ProjectInfo struct {
	Name        string `json:"name"`
	Tagline     string `json:"tagline"`
	Description string `json:"description"`
}

// BuildInfo holds the VCS and build metadata.
type BuildInfo struct {
	Commit string `json:"commit"`
	Date   string `json:"date"`
}

// ClusterInfo describes cluster/HA state.
type ClusterInfo struct {
	Enabled   bool     `json:"enabled"`
	Status    string   `json:"status,omitempty"`
	Primary   string   `json:"primary,omitempty"`
	Nodes     []string `json:"nodes,omitempty"`
	NodeCount int      `json:"node_count,omitempty"`
	Role      string   `json:"role,omitempty"`
}

// TorInfo describes the Tor hidden service status per AI.md PART 13 + PART 32.
type TorInfo struct {
	Enabled  bool   `json:"enabled"`
	Running  bool   `json:"running"`
	State    string `json:"state"`
	Status   string `json:"status"`
	Hostname string `json:"hostname"`
}

type CacheInfo struct {
	Fallback bool `json:"fallback"`
}

type DatabaseInfo struct {
	Fallback bool `json:"fallback"`
}

// FeaturesInfo lists optional feature toggles.
type FeaturesInfo struct {
	Tor           TorInfo       `json:"tor"`
	I2P           I2PInfo       `json:"i2p"`
	GeoIP         string        `json:"geoip"`
	Cache         CacheInfo     `json:"cache"`
	Database      *DatabaseInfo `json:"database,omitempty"`
	CustomSlugs   bool          `json:"custom_slugs"`
	Analytics     bool          `json:"analytics"`
	MultiUser     bool          `json:"multi_user"`
	Organizations bool          `json:"organizations"`
	CustomDomains bool          `json:"custom_domains"`
	Billing       bool          `json:"billing"`
	Federation    bool          `json:"federation"`
}

// HealthMetadata carries branding and project feature state into the cached
// public health snapshot without exposing configuration values.
type HealthMetadata struct {
	Project    ProjectInfo
	Features   FeaturesInfo
	Cluster    func(context.Context) ClusterInfo
	CheckOrder func() []string
}

// HealthClusterSnapshot returns the public cluster summary from the latest
// shared node registry without exposing private addresses or hostnames.
func HealthClusterSnapshot(ctx context.Context, st *store.Store, configDir string, localHeartbeatOK bool) ClusterInfo {
	info := ClusterInfo{}
	if st == nil || !st.ClusterEnabled() {
		return info
	}
	info.Enabled = true
	cluster := service.NewClusterService(st)
	if configDir != "" {
		cluster.SetConfigDir(configDir)
	}
	nodes, err := cluster.ListNodes(ctx)
	if err != nil {
		info.Status = "disconnected"
		return info
	}
	info.NodeCount = len(nodes)
	for _, node := range nodes {
		if strings.TrimSpace(node.PublicURL) != "" {
			info.Nodes = append(info.Nodes, node.PublicURL)
		}
	}
	primaryID, err := cluster.PrimaryNodeID(ctx)
	if err != nil {
		info.Status = "disconnected"
		return info
	}
	for _, node := range nodes {
		if node.ID == primaryID {
			info.Primary = node.PublicURL
			break
		}
	}
	identity := cluster.LocalIdentity()
	if identity.ID == "" {
		identity.ID = service.ClusterNodeID()
	}
	info.Status = clusterHealthStatus(nodes, identity.ID, localHeartbeatOK, time.Now())
	if identity.ID == primaryID {
		info.Role = "primary"
	} else {
		info.Role = "member"
	}
	return info
}

func clusterHealthStatus(nodes []service.ClusterNode, localID string, localHeartbeatOK bool, now time.Time) string {
	if !localHeartbeatOK || localID == "" {
		return "disconnected"
	}
	localFound := false
	for _, node := range nodes {
		if node.ID == localID {
			localFound = true
			if node.LastHeartbeat.IsZero() || now.Sub(node.LastHeartbeat) >= 90*time.Second {
				return "disconnected"
			}
			continue
		}
		if node.Status != "healthy" {
			return "degraded"
		}
	}
	if !localFound {
		return "disconnected"
	}
	return "connected"
}

// ChecksInfo holds subsystem liveness results. Values are stable status labels,
// never connection details. Dynamic blocklist checks are flattened into JSON.
type I2PInfo struct {
	State    string `json:"state"`
	Enabled  bool   `json:"enabled"`
	Running  bool   `json:"running"`
	Status   string `json:"status"`
	Hostname string `json:"hostname"`
	Provider string `json:"provider"`
}

type ChecksInfo struct {
	Database     string            `json:"database"`
	Cache        string            `json:"cache"`
	Disk         string            `json:"disk"`
	Scheduler    string            `json:"scheduler"`
	Cluster      string            `json:"cluster,omitempty"`
	Tor          string            `json:"tor,omitempty"`
	I2P          string            `json:"i2p,omitempty"`
	Config       string            `json:"config,omitempty"`
	Blocklists   map[string]string `json:"-"`
	GeoIP        map[string]string `json:"-"`
	SecurityData map[string]string `json:"-"`
	Replicas     map[string]string `json:"-"`
	Order        []string          `json:"-"`
}

type checksJSON ChecksInfo

func (c ChecksInfo) MarshalJSON() ([]byte, error) {
	data, err := json.Marshal(checksJSON(c))
	if err != nil {
		return nil, err
	}
	var out strings.Builder
	out.Grow(len(data) + 128)
	out.Write(data[:len(data)-1])
	checksByName := make(map[string]string, len(c.Blocklists)+len(c.GeoIP)+len(c.SecurityData)+len(c.Replicas))
	for _, checks := range []map[string]string{c.Blocklists, c.GeoIP, c.SecurityData, c.Replicas} {
		for name, status := range checks {
			checksByName[name] = status
		}
	}
	order := make([]string, 0, len(checksByName))
	seen := make(map[string]struct{}, len(checksByName))
	for _, name := range c.Order {
		if _, exists := checksByName[name]; exists {
			if _, duplicate := seen[name]; !duplicate {
				order = append(order, name)
				seen[name] = struct{}{}
			}
		}
	}
	for _, checks := range []map[string]string{c.GeoIP, c.Blocklists, c.SecurityData, c.Replicas} {
		for _, name := range sortedCheckNames(checks) {
			if _, exists := seen[name]; !exists {
				order = append(order, name)
				seen[name] = struct{}{}
			}
		}
	}
	for _, name := range order {
		status, exists := checksByName[name]
		if !exists {
			continue
		}
		encoded, err := json.Marshal(status)
		if err != nil {
			return nil, err
		}
		out.WriteByte(',')
		key, err := json.Marshal(name)
		if err != nil {
			return nil, err
		}
		out.Write(key)
		out.WriteByte(':')
		out.Write(encoded)
	}
	out.WriteByte('}')
	return []byte(out.String()), nil
}

func (c *ChecksInfo) UnmarshalJSON(data []byte) error {
	var fixed checksJSON
	if err := json.Unmarshal(data, &fixed); err != nil {
		return err
	}
	*c = ChecksInfo(fixed)
	decoder := json.NewDecoder(bytes.NewReader(data))
	if _, err := decoder.Token(); err != nil {
		return err
	}
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return err
		}
		name, ok := keyToken.(string)
		if !ok {
			return fmt.Errorf("health check key is not a string")
		}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return err
		}
		if !isDynamicHealthCheck(name) {
			continue
		}
		var status string
		if err := json.Unmarshal(raw, &status); err == nil {
			c.Order = append(c.Order, name)
			if strings.HasPrefix(name, "blocklist_") {
				if c.Blocklists == nil {
					c.Blocklists = make(map[string]string)
				}
				c.Blocklists[name] = status
			} else if strings.HasPrefix(name, "geoip_") {
				if c.GeoIP == nil {
					c.GeoIP = make(map[string]string)
				}
				c.GeoIP[name] = status
			} else if strings.HasPrefix(name, "replica_") || strings.HasPrefix(name, "replication_") {
				if c.Replicas == nil {
					c.Replicas = make(map[string]string)
				}
				c.Replicas[name] = status
			}
			if strings.HasPrefix(name, "data_") || name == "cve_nvd" || name == "trivy_db" {
				if c.SecurityData == nil {
					c.SecurityData = make(map[string]string)
				}
				c.SecurityData[name] = status
			}
		}
	}
	return nil
}

// MaintenanceInfo is included by the health endpoint while the application
// is serving its database-unavailable fallback.
type MaintenanceInfo struct {
	Reason      string                     `json:"reason"`
	Message     string                     `json:"message"`
	Since       time.Time                  `json:"since"`
	SelfHealing MaintenanceSelfHealingInfo `json:"self_healing"`
}

type MaintenanceSelfHealingInfo struct {
	Enabled     bool       `json:"enabled"`
	Exhausted   bool       `json:"exhausted"`
	Attempts    int        `json:"attempts"`
	LastAttempt *time.Time `json:"last_attempt"`
	NextAttempt *time.Time `json:"next_attempt"`
}

// StatsInfo holds request and operational statistics for the health response.
// Includes generic fields required by AI.md PART 13 plus caslink-specific fields.
type StatsInfo struct {
	// Standard fields required by AI.md PART 13
	RequestsTotal     int64 `json:"requests_total"`
	Requests24h       int64 `json:"requests_24h"`
	ActiveConnections int64 `json:"active_connections"`
	// Caslink-specific fields
	LinksTotal   int64 `json:"links_total"`
	Redirects24h int64 `json:"redirects_24h"`
}

// HealthHandler negotiates the public /server/healthz response.
func HealthHandler(version, commitID, buildDate, mode string, pages ...*PagesHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		resp := HealthResponse{
			Project: ProjectInfo{Name: "Caslink", Tagline: "Self-hosted URL shortener", Description: "A secure, mobile-first, fully self-hosted URL shortener"},
			Status:  "unhealthy", Version: version, GoVersion: runtime.Version(),
			Build: BuildInfo{Commit: commitID, Date: healthTimestamp(buildDate)}, Uptime: formatUptime(time.Since(startTime)),
			Mode: mode, Timestamp: time.Now().UTC().Truncate(time.Second), Cluster: ClusterInfo{Enabled: false},
			Features: FeaturesInfo{GeoIP: "active", Tor: TorInfo{State: "disabled", Status: "disabled"}, I2P: I2PInfo{State: "disabled", Status: "disabled", Provider: "none"}},
			Checks:   ChecksInfo{Database: "error", Cache: "ok", Disk: "ok", Scheduler: "error"},
		}
		format := healthFrontendResponseFormat(r)
		status := healthHTTPStatus(resp.Status)
		if format == "application/json" {
			_ = writeIndentedJSON(w, status, resp)
			return
		}
		if format == "text/html" && len(pages) > 0 && pages[0] != nil {
			pages[0].HealthStatus(w, r, resp, status)
			return
		}
		w.WriteHeader(status)
		writeFrontendHealthText(w, r, resp)
	}
}

// HealthFrontendHandler negotiates the browser representation of the public health route.
func HealthFrontendHandler(pages *PagesHandler, apiHandler, textHandler http.Handler) http.HandlerFunc {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		format := healthFrontendResponseFormat(r)
		if format == "application/json" {
			apiHandler.ServeHTTP(w, r)
			return
		}
		response, health, err := frontendHealthResponse(apiHandler, r)
		if err != nil {
			if pages == nil {
				textHandler.ServeHTTP(w, r)
				return
			}
			pages.RenderError(w, r, http.StatusServiceUnavailable)
			return
		}
		if format == "text/plain" {
			w.WriteHeader(response.Code)
			writeFrontendHealthText(w, r, health)
			return
		}
		if pages == nil {
			textHandler.ServeHTTP(w, r)
			return
		}
		pages.HealthStatus(w, r, health, response.Code)
	})
}

func healthFrontendResponseFormat(r *http.Request) string {
	accept := r.Header.Get("Accept")
	switch {
	case httputil.AcceptsMediaType(accept, "application/json"):
		return "application/json"
	case httputil.AcceptsMediaType(accept, "text/html"):
		return "text/html"
	case httputil.AcceptsMediaType(accept, "text/plain"), httputil.IsNonInteractiveClient(r):
		return "text/plain"
	default:
		return "text/html"
	}
}

func healthAPIResponseFormat(r *http.Request) string {
	if strings.HasSuffix(r.URL.Path, ".txt") {
		return "text/plain"
	}
	accept := r.Header.Get("Accept")
	switch {
	case httputil.AcceptsMediaType(accept, "application/json"):
		return "application/json"
	case httputil.AcceptsMediaType(accept, "text/plain"), httputil.IsNonInteractiveClient(r), httputil.IsTextBrowser(r):
		return "text/plain"
	default:
		return "application/json"
	}
}

func frontendHealthResponse(apiHandler http.Handler, r *http.Request) (*httptest.ResponseRecorder, HealthResponse, error) {
	request := r.Clone(r.Context())
	request.Header = r.Header.Clone()
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	apiHandler.ServeHTTP(response, request)
	var health HealthResponse
	if err := json.Unmarshal(response.Body.Bytes(), &health); err != nil {
		return response, HealthResponse{}, err
	}
	if health.Status == "" {
		return response, HealthResponse{}, fmt.Errorf("health response omitted status")
	}
	return response, health, nil
}

func writeFrontendHealthText(w http.ResponseWriter, r *http.Request, health HealthResponse) {
	lang := i18n.LangFromContext(r.Context())
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	projectTitle := health.Project.Name
	if health.Project.Tagline != "" {
		projectTitle += " - " + health.Project.Tagline
	}
	writeLine := func(format string, args ...any) bool {
		_, err := fmt.Fprintf(w, format, args...)
		return err == nil
	}
	if !writeLine("%s\n\n", projectTitle) || !writeLine("%-22s %s\n", i18n.T(lang, "health.status")+":", health.Status) {
		return
	}
	if len(health.DegradedReasons) > 0 && !writeLine("degraded_reasons: %s\n", strings.Join(health.DegradedReasons, ", ")) {
		return
	}
	if health.PendingRestart && !writeLine("%s: %s\n", i18n.T(lang, "health.restart_required"), strings.Join(health.RestartReason, ", ")) {
		return
	}
	if !writeLine("%-22s %s\n", i18n.T(lang, "health.version")+":", health.Version) ||
		!writeLine("%-22s %s (%s)\n", i18n.T(lang, "health.build")+":", health.Build.Commit, health.Build.Date) ||
		!writeLine("%-22s %s\n", i18n.T(lang, "health.go_version")+":", health.GoVersion) ||
		!writeLine("%-22s %s\n", i18n.T(lang, "health.uptime")+":", humanHealthDuration(lang, time.Since(startTime))) ||
		!writeLine("%-22s %s\n", i18n.T(lang, "health.mode")+":", health.Mode) ||
		!writeLine("%-22s %s\n\n", i18n.T(lang, "health.last_checked"), requestTimestamp(r, health.Timestamp)) {
		return
	}
	clusterState := i18n.T(lang, "health.disconnected")
	if health.Cluster.Enabled {
		clusterState = i18n.T(lang, "health.connected")
	}
	nodeCount := health.Cluster.NodeCount
	if nodeCount == 0 {
		nodeCount = len(health.Cluster.Nodes)
	}
	if !writeLine("%s: %s, %s %d (%s)\n\n", i18n.T(lang, "health.cluster"), clusterState, strings.ToLower(i18n.T(lang, "health.nodes")), nodeCount, health.Cluster.Role) ||
		!writeLine("%s\n", i18n.T(lang, "health.features")) {
		return
	}
	if !writeHealthFeature(w, i18n.T(lang, "health.feature.tor"), health.Features.Tor.Status, health.Features.Tor.Hostname) ||
		!writeHealthFeature(w, i18n.T(lang, "health.feature.i2p"), health.Features.I2P.Status, health.Features.I2P.Hostname) {
		return
	}
	if !writeHealthFeature(w, i18n.T(lang, "health.feature.geoip"), i18n.T(lang, "health.values.active"), "") {
		return
	}
	if health.Features.Database != nil {
		value := i18n.T(lang, "health.values.ok")
		if health.Features.Database.Fallback {
			value = i18n.T(lang, "health.values.fallback")
		}
		if !writeHealthFeature(w, i18n.T(lang, "health.check.database"), value, "") {
			return
		}
	}
	for _, feature := range []struct {
		name    string
		enabled bool
	}{{"custom_slugs", health.Features.CustomSlugs}, {"analytics", health.Features.Analytics}, {"multi_user", health.Features.MultiUser}, {"organizations", health.Features.Organizations}, {"custom_domains", health.Features.CustomDomains}, {"billing", health.Features.Billing}, {"federation", health.Features.Federation}} {
		value := i18n.T(lang, "health.disabled")
		if feature.enabled {
			value = i18n.T(lang, "health.enabled")
		}
		if !writeHealthFeature(w, i18n.T(lang, "health.feature."+feature.name), value, "") {
			return
		}
	}
	if !writeLine("\n%s\n", i18n.T(lang, "health.component_status")) {
		return
	}
	for _, check := range []struct{ name, value string }{{"database", health.Checks.Database}, {"cache", health.Checks.Cache}, {"disk", health.Checks.Disk}, {"scheduler", health.Checks.Scheduler}, {"cluster", health.Checks.Cluster}, {"config", health.Checks.Config}, {"tor", health.Checks.Tor}, {"i2p", health.Checks.I2P}} {
		if check.value != "" {
			if !writeHealthFeature(w, i18n.T(lang, "health.check."+check.name), check.value, "") {
				return
			}
		}
	}
	dynamicChecks := dynamicHealthCheckValues(health.Checks)
	for _, name := range dynamicHealthCheckNames(health.Checks) {
		if !writeHealthFeature(w, healthCheckLabel(lang, name), dynamicChecks[name], "") {
			return
		}
	}
	if !writeLine("\n%s\n", i18n.T(lang, "health.server_statistics")) ||
		!writeLine("%-22s %s\n", i18n.T(lang, "health.total_requests")+":", commonformat.Count(lang, health.Stats.RequestsTotal)) ||
		!writeLine("%-22s %s\n", i18n.T(lang, "health.requests_24h")+":", commonformat.Count(lang, health.Stats.Requests24h)) {
		return
	}
	if !writeLine("%-22s %s\n", i18n.T(lang, "health.active_connections")+":", commonformat.Count(lang, health.Stats.ActiveConnections)) {
		return
	}
}

func writeHealthFeature(w http.ResponseWriter, label, value, hostname string) bool {
	if hostname != "" {
		value += " - " + hostname
	}
	_, err := fmt.Fprintf(w, "  %-20s %s\n", label+":", value)
	return err == nil
}

func humanHealthDuration(lang string, duration time.Duration) string {
	return commonformat.Duration(lang, duration)
}

// MaintenanceHealthHandler responds with the PART 8 maintenance health shape.
// It always returns 503 while the full application is unavailable.
func MaintenanceHealthHandler(version, commitID, buildDate, mode string, maintenance func() MaintenanceInfo, pages ...*PagesHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		info := MaintenanceInfo{}
		if maintenance != nil {
			info = maintenance()
		}
		resp := HealthResponse{
			Project: ProjectInfo{Name: "Caslink", Tagline: "Self-hosted URL shortener", Description: "A secure, mobile-first, fully self-hosted URL shortener"},
			Status:  "maintenance", Maintenance: &info, Version: version, GoVersion: runtime.Version(),
			Build: BuildInfo{Commit: commitID, Date: healthTimestamp(buildDate)}, Uptime: formatUptime(time.Since(startTime)),
			Mode: mode, Timestamp: time.Now().UTC().Truncate(time.Second), Cluster: ClusterInfo{Enabled: false},
			Features: FeaturesInfo{Tor: TorInfo{Enabled: true, State: "error", Status: "unavailable"}, I2P: I2PInfo{State: "error", Enabled: true, Status: "unavailable", Provider: "none"}},
			Checks:   ChecksInfo{Database: "error", Cache: "ok", Disk: "ok", Scheduler: "error", Config: "ok"},
		}
		if info.Reason == "cluster_join" {
			resp.Checks.Database = "ok"
			resp.Checks.Scheduler = "ok"
		}
		apiRoute := strings.HasPrefix(r.URL.Path, "/api/")
		format := healthAPIResponseFormat(r)
		if !apiRoute {
			format = healthFrontendResponseFormat(r)
		}
		if format == "text/plain" {
			w.WriteHeader(http.StatusServiceUnavailable)
			if apiRoute {
				writeHealthText(w, resp)
			} else {
				writeFrontendHealthText(w, r, resp)
			}
			return
		}
		if format == "application/json" {
			_ = writeIndentedJSON(w, http.StatusServiceUnavailable, resp)
			return
		}
		for _, page := range pages {
			if page != nil {
				page.HealthStatus(w, r, resp, http.StatusServiceUnavailable)
				return
			}
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		writeFrontendHealthText(w, r, resp)
	}
}

// APIHealthHandler negotiates the /api/v1/server/healthz response.
// The store parameter is used to probe the DB; pass nil for testing.
// getTorManager may be nil when Tor is not available.
// getCounters returns (requestsTotal, requests24h, activeConnections) from server-level atomics.
func APIHealthHandler(version, commitID, buildDate, mode string, st *store.Store, getTorManager func() *apktor.TorManager, getCounters func() (int64, int64, int64)) http.HandlerFunc {
	return APIHealthHandlerWithI2P(version, commitID, buildDate, mode, st, getTorManager, nil, false, getCounters)
}

func APIHealthHandlerWithI2P(version, commitID, buildDate, mode string, st *store.Store, getTorManager func() *apktor.TorManager, getI2PManager func() *i2psvc.Manager, i2pConfigured bool, getCounters func() (int64, int64, int64)) http.HandlerFunc {
	return APIHealthHandlerWithExposure(version, commitID, buildDate, mode, st, getTorManager, getI2PManager, i2pConfigured, true, true, getCounters)
}

// APIHealthHandlerWithExposure applies the configured public overlay-address disclosure policies.
func APIHealthHandlerWithExposure(version, commitID, buildDate, mode string, st *store.Store, getTorManager func() *apktor.TorManager, getI2PManager func() *i2psvc.Manager, i2pConfigured, i2pExposed, torExposed bool, getCounters func() (int64, int64, int64)) http.HandlerFunc {
	return APIHealthHandlerWithBlocklists(version, commitID, buildDate, mode, st, getTorManager, getI2PManager, i2pConfigured, i2pExposed, torExposed, getCounters, nil)
}

func APIHealthHandlerWithBlocklists(version, commitID, buildDate, mode string, st *store.Store, getTorManager func() *apktor.TorManager, getI2PManager func() *i2psvc.Manager, i2pConfigured, i2pExposed, torExposed bool, getCounters func() (int64, int64, int64), getBlocklistChecks func() map[string]string, getGeoIPChecks ...func() map[string]string) http.HandlerFunc {
	return APIHealthHandlerWithDegradedReasons(version, commitID, buildDate, mode, st, getTorManager, getI2PManager, i2pConfigured, i2pExposed, torExposed, getCounters, getBlocklistChecks, nil, getGeoIPChecks...)
}

// APIHealthHandlerWithDegradedReasons adds non-component runtime reasons to
// health output without exposing credential values.
func APIHealthHandlerWithDegradedReasons(version, commitID, buildDate, mode string, st *store.Store, getTorManager func() *apktor.TorManager, getI2PManager func() *i2psvc.Manager, i2pConfigured, i2pExposed, torExposed bool, getCounters func() (int64, int64, int64), getBlocklistChecks func() map[string]string, getDegradedReasons func() []string, getGeoIPChecks ...func() map[string]string) http.HandlerFunc {
	handler, _ := APIHealthHandlerWithDegradedReasonsAndRefresh(version, commitID, buildDate, mode, st, getTorManager, getI2PManager, i2pConfigured, i2pExposed, torExposed, getCounters, getBlocklistChecks, getDegradedReasons, getGeoIPChecks...)
	return handler
}

// APIHealthHandlerWithDegradedReasonsAndRefresh returns a read-only health
// handler and the refresh operation used by the built-in scheduler.
func APIHealthHandlerWithDegradedReasonsAndRefresh(version, commitID, buildDate, mode string, st *store.Store, getTorManager func() *apktor.TorManager, getI2PManager func() *i2psvc.Manager, i2pConfigured, i2pExposed, torExposed bool, getCounters func() (int64, int64, int64), getBlocklistChecks func() map[string]string, getDegradedReasons func() []string, getGeoIPChecks ...func() map[string]string) (http.HandlerFunc, func(context.Context) error) {
	return APIHealthHandlerWithRuntimeStateAndRefresh(version, commitID, buildDate, mode, st, getTorManager, getI2PManager, i2pConfigured, i2pExposed, torExposed, getCounters, getBlocklistChecks, getDegradedReasons, nil, getGeoIPChecks...)
}

// APIHealthHandlerWithRuntimeStateAndRefresh includes process-level state
// that can change independently of the component health checks.
func APIHealthHandlerWithRuntimeStateAndRefresh(version, commitID, buildDate, mode string, st *store.Store, getTorManager func() *apktor.TorManager, getI2PManager func() *i2psvc.Manager, i2pConfigured, i2pExposed, torExposed bool, getCounters func() (int64, int64, int64), getBlocklistChecks func() map[string]string, getDegradedReasons func() []string, getRestartReasons func() []string, getGeoIPChecks ...func() map[string]string) (http.HandlerFunc, func(context.Context) error) {
	return APIHealthHandlerWithMetadataAndRefresh(version, commitID, buildDate, mode, st, getTorManager, getI2PManager, i2pConfigured, i2pExposed, torExposed, getCounters, getBlocklistChecks, getDegradedReasons, getRestartReasons, HealthMetadata{}, getGeoIPChecks...)
}

// APIHealthHandlerWithMetadataAndRefresh adds project branding and feature
// metadata to the cached health response.
func APIHealthHandlerWithMetadataAndRefresh(version, commitID, buildDate, mode string, st *store.Store, getTorManager func() *apktor.TorManager, getI2PManager func() *i2psvc.Manager, i2pConfigured, i2pExposed, torExposed bool, getCounters func() (int64, int64, int64), getBlocklistChecks func() map[string]string, getDegradedReasons func() []string, getRestartReasons func() []string, metadata HealthMetadata, getGeoIPChecks ...func() map[string]string) (http.HandlerFunc, func(context.Context) error) {
	var snapshotMu sync.Mutex
	var snapshot HealthResponse
	refresh := func(ctx context.Context) error {
		checks := ChecksInfo{
			// The in-process memory cache is the single-instance default and
			// is always available; a distributed cache (valkey/redis), when
			// configured, would report its own probe result here.
			Cache:     "ok",
			Scheduler: "ok",
			Disk:      "ok",
		}
		cacheFallback := st != nil && st.CacheFallback()
		if cacheFallback {
			checks.Cache = "error"
		}

		var databaseErr error
		if st != nil {
			databaseErr = st.CheckDatabase(ctx)
		}
		databaseFallback := st != nil && st.DBLocality() == "remote" && st.HasMirror() && st.Degraded()
		switch {
		case databaseFallback:
			checks.Database = "degraded"
		case st != nil && databaseErr == nil:
			checks.Database = "ok"
		default:
			checks.Database = "error"
		}

		// Tor health check
		torInfo := TorInfo{Status: "disabled"}
		if getTorManager != nil {
			if tm := getTorManager(); tm != nil {
				torStatus := tm.HealthStatus()
				hostname := publicTorHostname(torStatus.Hostname, torExposed)
				torInfo, checks.Tor = normalizeTorHealthWithState(torStatus.Enabled, torStatus.Running, torStatus.Status, torStatus.State, hostname)
			}
		}

		managerStatus := i2psvc.Status{State: i2psvc.StateDisabled, Provider: i2psvc.ProviderNone}
		if i2pConfigured && getI2PManager != nil {
			if manager := getI2PManager(); manager != nil {
				managerStatus = manager.Status()
			}
		}
		i2pInfo, i2pCheck := normalizeI2PHealthWithExposure(i2pConfigured, managerStatus, i2pExposed)
		checks.I2P = i2pCheck
		if getBlocklistChecks != nil {
			checks.Blocklists = getBlocklistChecks()
		}
		if len(getGeoIPChecks) > 0 && getGeoIPChecks[0] != nil {
			checks.GeoIP = getGeoIPChecks[0]()
		}
		if len(getGeoIPChecks) > 1 && getGeoIPChecks[1] != nil {
			checks.SecurityData = getGeoIPChecks[1]()
		}
		if len(getGeoIPChecks) > 2 && getGeoIPChecks[2] != nil {
			checks.Replicas = getGeoIPChecks[2]()
		}
		if metadata.CheckOrder != nil {
			checks.Order = metadata.CheckOrder()
		}

		status := "healthy"
		if checks.Database == "error" {
			status = "unhealthy"
		} else if checks.Database == "degraded" || checks.Cache == "error" || checks.I2P == "degraded" || checks.Tor == "degraded" || hasDegradedBlocklist(checks.Blocklists) || hasDegradedBlocklist(checks.GeoIP) || hasDegradedBlocklist(checks.SecurityData) || hasDegradedBlocklist(checks.Replicas) {
			status = "degraded"
		}
		degradedReasons := healthDegradedReasons(getDegradedReasons)
		if len(degradedReasons) > 0 && status == "healthy" {
			status = "degraded"
		}
		restartReasons := normalizedRestartReasons(getRestartReasons)
		if len(restartReasons) > 0 && status == "healthy" {
			status = "restart_required"
		}

		var reqTotal, reqs24h, activeConn int64
		if getCounters != nil {
			reqTotal, reqs24h, activeConn = getCounters()
		}
		if activeConn < 1 {
			activeConn = 1
		}

		var linksTotal, redirects24h int64
		if st != nil {
			if n, err := st.CountURLs(); err == nil {
				linksTotal = n
			}
			if n, err := st.CountClicks24h(); err == nil {
				redirects24h = n
			}
		}

		project := metadata.Project
		if project.Name == "" {
			project = ProjectInfo{Name: "Caslink", Tagline: "Self-hosted URL shortener", Description: "A secure, mobile-first, fully self-hosted URL shortener"}
		}
		features := metadata.Features
		features.GeoIP = "active"
		features.Cache = CacheInfo{Fallback: cacheFallback}
		if st != nil && st.DBLocality() == "remote" {
			features.Database = &DatabaseInfo{Fallback: databaseFallback}
		} else {
			features.Database = nil
		}
		features.Tor = torInfo
		features.I2P = i2pInfo
		cluster := ClusterInfo{Enabled: false, Nodes: []string{}}
		if metadata.Cluster != nil {
			cluster = metadata.Cluster(ctx)
		}
		resp := HealthResponse{
			Project:        project,
			Status:         status,
			PendingRestart: len(restartReasons) > 0,
			RestartReason:  restartReasons,
			Version:        version,
			GoVersion:      runtime.Version(),
			Build: BuildInfo{
				Commit: commitID,
				Date:   healthTimestamp(buildDate),
			},
			Uptime:    formatUptime(time.Since(startTime)),
			Mode:      mode,
			Timestamp: time.Now().UTC().Truncate(time.Second),
			Cluster:   cluster,
			Features:  features,
			Checks:    checks,
			Stats: StatsInfo{
				RequestsTotal:     reqTotal,
				Requests24h:       reqs24h,
				ActiveConnections: activeConn,
				LinksTotal:        linksTotal,
				Redirects24h:      redirects24h,
			},
		}
		if status == "degraded" {
			resp.DegradedReasons = degradedReasons
		}
		snapshotMu.Lock()
		snapshot = resp
		snapshotMu.Unlock()
		return nil
	}
	_ = refresh(context.Background())
	handler := func(w http.ResponseWriter, r *http.Request) {
		snapshotMu.Lock()
		resp := snapshot
		snapshotMu.Unlock()
		resp.RestartReason = normalizedRestartReasons(getRestartReasons)
		resp.PendingRestart = len(resp.RestartReason) > 0
		if resp.Status == "restart_required" && !resp.PendingRestart {
			resp.Status = "healthy"
		} else if resp.Status == "healthy" && resp.PendingRestart {
			resp.Status = "restart_required"
		}
		writeAPIHealthResponse(w, r, resp)
	}
	return handler, refresh
}

func normalizedRestartReasons(getReasons func() []string) []string {
	if getReasons == nil {
		return nil
	}
	allowed := map[string]struct{}{
		"server.port": {}, "server.address": {}, "server.daemonize": {}, "server.pid_file": {},
		"config.dir": {}, "data.dir": {}, "cache.dir": {}, "logging.dir": {}, "backup.dir": {},
		"logging.audit_log.group": {}, "logging.audit_log.file": {},
	}
	seen := make(map[string]struct{})
	for _, reason := range getReasons() {
		if _, ok := allowed[reason]; ok {
			seen[reason] = struct{}{}
			continue
		}
		if strings.HasPrefix(reason, "db.") || strings.HasPrefix(reason, "ssl.") && !strings.HasPrefix(reason, "ssl.letsencrypt.") {
			seen[reason] = struct{}{}
		}
	}
	reasons := make([]string, 0, len(seen))
	for reason := range seen {
		reasons = append(reasons, reason)
	}
	sort.Strings(reasons)
	return reasons
}

func healthDegradedReasons(getReasons func() []string) []string {
	if getReasons == nil {
		return nil
	}
	allowed := map[string]struct{}{"server_token_invalid": {}, "secrets_unreadable": {}}
	seen := make(map[string]struct{})
	reasons := make([]string, 0, len(allowed))
	for _, reason := range getReasons() {
		if _, ok := allowed[reason]; !ok {
			continue
		}
		if _, ok := seen[reason]; ok {
			continue
		}
		seen[reason] = struct{}{}
		reasons = append(reasons, reason)
	}
	sort.Strings(reasons)
	return reasons
}

func writeAPIHealthResponse(w http.ResponseWriter, r *http.Request, resp HealthResponse) {
	status := healthHTTPStatus(resp.Status)
	if healthAPIResponseFormat(r) == "text/plain" {
		w.WriteHeader(status)
		writeHealthText(w, resp)
		return
	}
	encoded, err := json.Marshal(resp)
	if err != nil {
		http.Error(w, "health response unavailable", http.StatusInternalServerError)
		return
	}
	var output map[string]any
	if err := json.Unmarshal(encoded, &output); err != nil {
		http.Error(w, "health response unavailable", http.StatusInternalServerError)
		return
	}
	_ = writeIndentedJSON(w, status, output)
}

func hasDegradedBlocklist(checks map[string]string) bool {
	for _, status := range checks {
		if status == "degraded" || status == "error" {
			return true
		}
	}
	return false
}

func sortedCheckNames(checks map[string]string) []string {
	names := make([]string, 0, len(checks))
	for name := range checks {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func dynamicHealthCheckValues(checks ChecksInfo) map[string]string {
	values := make(map[string]string, len(checks.Blocklists)+len(checks.GeoIP)+len(checks.SecurityData)+len(checks.Replicas))
	for _, group := range []map[string]string{checks.GeoIP, checks.Blocklists, checks.SecurityData, checks.Replicas} {
		for key, value := range group {
			values[key] = value
		}
	}
	return values
}

func dynamicHealthCheckNames(checks ChecksInfo) []string {
	values := dynamicHealthCheckValues(checks)
	order := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, key := range checks.Order {
		if _, exists := values[key]; exists {
			if _, duplicate := seen[key]; !duplicate {
				order = append(order, key)
				seen[key] = struct{}{}
			}
		}
	}
	for _, group := range []map[string]string{checks.GeoIP, checks.Blocklists, checks.SecurityData, checks.Replicas} {
		for _, key := range sortedCheckNames(group) {
			if _, exists := seen[key]; !exists {
				order = append(order, key)
				seen[key] = struct{}{}
			}
		}
	}
	return order
}

func isDynamicHealthCheck(name string) bool {
	return strings.HasPrefix(name, "blocklist_") || strings.HasPrefix(name, "geoip_") || strings.HasPrefix(name, "replica_") || strings.HasPrefix(name, "replication_") || strings.HasPrefix(name, "data_") || name == "cve_nvd" || name == "trivy_db"
}

func healthCheckLabel(lang, key string) string {
	if label := i18n.T(lang, "health.check."+key); label != "health.check."+key {
		return label
	}
	kind, id, ok := strings.Cut(key, "_")
	if ok {
		label := i18n.Tf(lang, "health.check_kind."+kind, "id", id)
		if label != "health.check_kind."+kind && label != "health.check_kind."+kind+" {id}" {
			return label
		}
	}
	return i18n.Tf(lang, "health.check.unknown", "key", key)
}

func publicTorHostname(hostname string, exposed bool) string {
	if !exposed {
		return ""
	}
	return hostname
}

func healthHTTPStatus(status string) int {
	switch status {
	case "unhealthy", "maintenance", "shutting_down":
		return http.StatusServiceUnavailable
	default:
		return http.StatusOK
	}
}

func writeHealthText(w http.ResponseWriter, resp HealthResponse) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	write := func(format string, values ...any) bool {
		_, err := fmt.Fprintf(w, format, values...)
		return err == nil
	}
	if !write("project.name: %s\nproject.tagline: %s\nproject.description: %s\nstatus: %s\n", resp.Project.Name, resp.Project.Tagline, resp.Project.Description, resp.Status) {
		return
	}
	if len(resp.DegradedReasons) > 0 {
		if !write("degraded_reasons: %s\n", strings.Join(resp.DegradedReasons, ", ")) {
			return
		}
	}
	if resp.PendingRestart {
		if !write("pending_restart: true\nrestart_reason: %s\n", strings.Join(resp.RestartReason, ", ")) {
			return
		}
	}
	if resp.Maintenance != nil {
		info := resp.Maintenance
		if !write("maintenance.reason: %s\nmaintenance.message: %s\nmaintenance.since: %s\nmaintenance.self_healing.enabled: %t\nmaintenance.self_healing.exhausted: %t\nmaintenance.self_healing.attempts: %d\n", info.Reason, info.Message, info.Since.UTC().Format(time.RFC3339), info.SelfHealing.Enabled, info.SelfHealing.Exhausted, info.SelfHealing.Attempts) {
			return
		}
		if info.SelfHealing.LastAttempt != nil && !write("maintenance.self_healing.last_attempt: %s\n", info.SelfHealing.LastAttempt.UTC().Format(time.RFC3339)) {
			return
		}
		if info.SelfHealing.NextAttempt != nil && !write("maintenance.self_healing.next_attempt: %s\n", info.SelfHealing.NextAttempt.UTC().Format(time.RFC3339)) {
			return
		}
	}
	if !write("version: %s\ngo_version: %s\nbuild.commit: %s\nbuild.date: %s\nuptime: %s\nmode: %s\ntimestamp: %s\n", resp.Version, resp.GoVersion, resp.Build.Commit, resp.Build.Date, resp.Uptime, resp.Mode, resp.Timestamp.UTC().Truncate(time.Second).Format(time.RFC3339)) {
		return
	}
	if !write("cluster.enabled: %t\n", resp.Cluster.Enabled) {
		return
	}
	if resp.Cluster.Status != "" && !write("cluster.status: %s\n", resp.Cluster.Status) {
		return
	}
	if resp.Cluster.Primary != "" && !write("cluster.primary: %s\n", resp.Cluster.Primary) {
		return
	}
	if len(resp.Cluster.Nodes) > 0 && !write("cluster.nodes: %s\n", strings.Join(resp.Cluster.Nodes, ", ")) {
		return
	}
	if resp.Cluster.NodeCount > 0 && !write("cluster.node_count: %d\n", resp.Cluster.NodeCount) {
		return
	}
	if resp.Cluster.Role != "" && !write("cluster.role: %s\n", resp.Cluster.Role) {
		return
	}
	if !write("features.tor: %s\nfeatures.i2p: %s\nfeatures.geoip: %s\nfeatures.cache.fallback: %t\n", resp.Features.Tor.Status, resp.Features.I2P.Status, resp.Features.GeoIP, resp.Features.Cache.Fallback) {
		return
	}
	if resp.Features.Database != nil && !write("features.database.fallback: %t\n", resp.Features.Database.Fallback) {
		return
	}
	if !write("features.multi_user: %t\nfeatures.organizations: %t\nfeatures.custom_domains: %t\nfeatures.billing: %t\nfeatures.federation: %t\nfeatures.custom_slugs: %t\nfeatures.analytics: %t\n", resp.Features.MultiUser, resp.Features.Organizations, resp.Features.CustomDomains, resp.Features.Billing, resp.Features.Federation, resp.Features.CustomSlugs, resp.Features.Analytics) {
		return
	}
	for _, check := range []struct{ name, value string }{{"database", resp.Checks.Database}, {"cache", resp.Checks.Cache}, {"disk", resp.Checks.Disk}, {"scheduler", resp.Checks.Scheduler}, {"cluster", resp.Checks.Cluster}, {"config", resp.Checks.Config}, {"tor", resp.Checks.Tor}, {"i2p", resp.Checks.I2P}} {
		if check.value != "" && !write("checks.%s: %s\n", check.name, check.value) {
			return
		}
	}
	dynamicChecks := dynamicHealthCheckValues(resp.Checks)
	for _, name := range dynamicHealthCheckNames(resp.Checks) {
		if !write("checks.%s: %s\n", name, dynamicChecks[name]) {
			return
		}
	}
	if !write("stats.requests_total: %d\nstats.requests_24h: %d\nstats.active_connections: %d\nstats.links_total: %d\nstats.redirects_24h: %d\n", resp.Stats.RequestsTotal, resp.Stats.Requests24h, resp.Stats.ActiveConnections, resp.Stats.LinksTotal, resp.Stats.Redirects24h) {
		return
	}
}

func healthTimestamp(value string) string {
	if value == "" {
		return ""
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return ""
	}
	return parsed.UTC().Truncate(time.Second).Format(time.RFC3339)
}

func normalizeTorHealth(enabled, running bool, status, hostname string) (TorInfo, string) {
	return normalizeTorHealthWithState(enabled, running, status, "", hostname)
}

func normalizeTorHealthWithState(enabled, running bool, status, state, hostname string) (TorInfo, string) {
	if state == "" {
		switch status {
		case "starting":
			state = "starting"
		case "healthy":
			state = "running"
		case "unavailable":
			state = "error"
		default:
			state = "disabled"
		}
	}
	info := TorInfo{State: state, Status: "disabled"}
	switch status {
	case "disabled":
		return info, ""
	case "starting":
		if enabled {
			info.Enabled, info.Status = true, "starting"
			return info, "ok"
		}
	case "healthy":
		if enabled && running {
			info.Enabled, info.Running, info.Status, info.Hostname = true, true, "healthy", hostname
			return info, "ok"
		}
	case "unavailable":
		if enabled {
			info.Enabled, info.Status = true, "unavailable"
			return info, "degraded"
		}
	}
	info.Enabled, info.State, info.Status = true, "error", "unavailable"
	return info, "degraded"
}

func normalizeI2PHealth(configured bool, state i2psvc.Status) (I2PInfo, string) {
	return normalizeI2PHealthWithExposure(configured, state, true)
}

func normalizeI2PHealthWithExposure(configured bool, state i2psvc.Status, exposed bool) (I2PInfo, string) {
	info := I2PInfo{State: string(i2psvc.StateDisabled), Status: "disabled", Provider: string(i2psvc.ProviderNone)}
	if !configured {
		return info, ""
	}
	info.State = string(state.State)
	if state.State == i2psvc.StateDisabled || state.State == i2psvc.StateNoProvider || state.Provider == i2psvc.ProviderNone {
		if state.State == "" {
			info.State = string(i2psvc.StateDisabled)
		}
		info.Status = "disabled"
		return info, ""
	}
	info.Enabled, info.Provider = true, string(state.Provider)
	switch state.State {
	case i2psvc.StateStarting, i2psvc.StateBuilding:
		info.Status = "starting"
		return info, "ok"
	case i2psvc.StateRunning:
		if state.EepsiteAddress != "" {
			info.Running, info.Status = true, "healthy"
			if exposed {
				info.Hostname = state.EepsiteAddress
			}
			return info, "ok"
		}
	}
	info.Status = "unavailable"
	return info, "degraded"
}

// formatUptime formats a duration into a human-readable string.
func formatUptime(d time.Duration) string {
	days := int(d.Hours() / 24)
	hours := int(d.Hours()) % 24
	minutes := int(d.Minutes()) % 60

	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm", days, hours, minutes)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh %dm", hours, minutes)
	}
	return fmt.Sprintf("%dm", minutes)
}
