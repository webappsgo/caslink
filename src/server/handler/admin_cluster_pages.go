package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	commonformat "github.com/webappsgo/caslink/src/common/format"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/server/service"
)

type clusterTelemetry struct {
	CPUUsagePercent  *float64 `json:"cpu_usage_percent"`
	MemoryUsedBytes  *uint64  `json:"memory_used_bytes"`
	MemoryTotalBytes *uint64  `json:"memory_total_bytes"`
	DiskUsedBytes    *uint64  `json:"disk_used_bytes"`
	DiskTotalBytes   *uint64  `json:"disk_total_bytes"`
	DatabaseStatus   string   `json:"database_status"`
	DatabaseLatency  *int64   `json:"database_latency_ms"`
	Tor              struct {
		Enabled      bool   `json:"enabled"`
		Running      bool   `json:"running"`
		Status       string `json:"status"`
		OnionAddress string `json:"onion_address"`
	} `json:"tor"`
}

// ConfigClusterNode renders a server-side detail view for one cluster node.
func (h *AdminHandler) ConfigClusterNode(w http.ResponseWriter, r *http.Request) {
	if h.clusterService == nil {
		http.Error(w, i18n.Tr(r, "admin_config.cluster_unavailable"), http.StatusServiceUnavailable)
		return
	}
	node, err := h.clusterService.GetNode(r.Context(), chi.URLParam(r, "node"))
	if errors.Is(err, service.ErrClusterNodeNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, i18n.Tr(r, "admin_config.cluster_unavailable"), http.StatusServiceUnavailable)
		return
	}
	var telemetry clusterTelemetry
	if node.SystemInfo != "" {
		_ = json.Unmarshal([]byte(node.SystemInfo), &telemetry)
	}
	tr := func(key string) string { return template.HTMLEscapeString(i18n.Tr(r, "admin_cluster."+key)) }
	value := func(v string) string {
		if v == "" {
			return tr("unavailable")
		}
		return template.HTMLEscapeString(jsonutil.SanitizeText(v, ""))
	}
	percent := func(v *float64) string {
		if v == nil {
			return tr("unavailable")
		}
		return fmt.Sprintf("%.1f%%", *v)
	}
	bytesValue := func(v *uint64) string {
		if v == nil {
			return tr("unavailable")
		}
		return template.HTMLEscapeString(commonformat.Size(i18n.LangFromContext(r.Context()), *v))
	}
	lastHeartbeat := tr("unavailable")
	if !node.LastHeartbeat.IsZero() {
		lastHeartbeat = template.HTMLEscapeString(requestTimestamp(r, node.LastHeartbeat))
	}
	connection := node.Status
	if connection == "" {
		connection = tr("unavailable")
	} else {
		connection = template.HTMLEscapeString(jsonutil.SanitizeText(connection, ""))
	}
	databaseStatus := telemetry.DatabaseStatus
	if databaseStatus == "" {
		databaseStatus = tr("unavailable")
	} else {
		databaseStatus = template.HTMLEscapeString(jsonutil.SanitizeText(databaseStatus, ""))
	}
	dbLatency := tr("unavailable")
	if telemetry.DatabaseLatency != nil {
		dbLatency = fmt.Sprintf("%d ms", *telemetry.DatabaseLatency)
	}
	torStatus := telemetry.Tor.Status
	if torStatus == "" {
		torStatus = tr("unavailable")
	} else {
		torStatus = template.HTMLEscapeString(jsonutil.SanitizeText(torStatus, ""))
	}
	torAddress := template.HTMLEscapeString(jsonutil.SanitizeText(telemetry.Tor.OnionAddress, "url"))
	uptime := template.HTMLEscapeString(commonformat.Duration(i18n.LangFromContext(r.Context()), time.Duration(max(node.UptimeSeconds, 0))*time.Second))
	content := fmt.Sprintf(`<p><a href="%s/nodes">%s</a></p>
<h1 class="page-title">%s: %s</h1>
<section class="card"><h2>%s</h2><dl class="cluster-node-details">
<div><dt>%s</dt><dd>%s</dd></div><div><dt>%s</dt><dd>%s</dd></div><div><dt>%s</dt><dd class="ip-address">%s</dd></div><div><dt>%s</dt><dd>%s</dd></div><div><dt>%s</dt><dd>%s</dd></div></dl></section>
<section class="card"><h2>%s</h2><dl class="cluster-node-details"><div><dt>%s</dt><dd>%s</dd></div><div><dt>%s</dt><dd>%s</dd></div></dl></section>
<section class="card"><h2>%s</h2><dl class="cluster-node-details"><div><dt>%s</dt><dd>%s</dd></div><div><dt>%s</dt><dd>%s / %s</dd></div><div><dt>%s</dt><dd>%s / %s</dd></div></dl></section>
<section class="card"><h2>%s</h2><dl class="cluster-node-details"><div><dt>%s</dt><dd>%s</dd></div><div><dt>%s</dt><dd>%s</dd></div></dl></section>
<section class="card"><h2>%s</h2><dl class="cluster-node-details"><div><dt>%s</dt><dd>%s</dd></div><div><dt>%s</dt><dd class="onion-address">%s</dd></div></dl></section>`,
		template.HTMLEscapeString(h.basePath()), tr("back_to_nodes"), tr("detail_title"), value(node.Hostname), tr("info"), tr("name"), value(node.ID), tr("hostname"), value(node.Hostname), tr("ip"), value(node.IPAddress), tr("version"), value(node.Version), tr("uptime"), uptime,
		tr("status_section"), tr("connection_status"), connection, tr("last_heartbeat"), lastHeartbeat,
		tr("system"), tr("cpu_usage"), percent(telemetry.CPUUsagePercent), tr("memory_usage"), bytesValue(telemetry.MemoryUsedBytes), bytesValue(telemetry.MemoryTotalBytes), tr("disk_usage"), bytesValue(telemetry.DiskUsedBytes), bytesValue(telemetry.DiskTotalBytes),
		tr("database"), tr("database_status"), databaseStatus, tr("query_latency"), dbLatency,
		tr("tor"), tr("hidden_service_status"), torStatus, tr("onion_address"), torAddress)
	h.adminLayout(w, r, tr("title"), "/nodes", template.HTML(localizeAdminHeadings(r, content)), "", "")
}
