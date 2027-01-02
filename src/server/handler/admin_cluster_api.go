package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

type clusterNodeResponse struct {
	ID            string `json:"id"`
	DisplayName   string `json:"display_name"`
	PublicURL     string `json:"public_url"`
	Hostname      string `json:"hostname"`
	Version       string `json:"version"`
	CommitHash    string `json:"commit_hash"`
	Status        string `json:"status"`
	JoinedAt      string `json:"joined_at"`
	LastHeartbeat string `json:"last_heartbeat"`
	UptimeSeconds int64  `json:"uptime_seconds"`
}

type clusterNodeDetailResponse struct {
	ID            string                      `json:"id"`
	DisplayName   string                      `json:"display_name"`
	PublicURL     string                      `json:"public_url"`
	Hostname      string                      `json:"hostname"`
	Version       string                      `json:"version"`
	CommitHash    string                      `json:"commit_hash"`
	Status        string                      `json:"status"`
	JoinedAt      string                      `json:"joined_at"`
	LastHeartbeat string                      `json:"last_heartbeat"`
	UptimeSeconds int64                       `json:"uptime_seconds"`
	System        clusterNodeSystemResponse   `json:"system"`
	Database      clusterNodeDatabaseResponse `json:"database"`
	Tor           clusterNodeTorResponse      `json:"tor"`
}

// ClusterNodesResponse is the data object returned by the cluster node list API.
type ClusterNodesResponse struct {
	Nodes []clusterNodeResponse `json:"nodes"`
}

// ClusterNodeResponse is one node entry returned by the cluster API.
type ClusterNodeResponse = clusterNodeResponse

// ClusterNodeDetailResponse is the detail object returned by the cluster API.
type ClusterNodeDetailResponse = clusterNodeDetailResponse

type clusterNodeHeartbeatTelemetry struct {
	CPUPercent       *float64 `json:"cpu_usage_percent"`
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

type clusterNodeSystemResponse struct {
	Status           string   `json:"status"`
	CPUPercent       *float64 `json:"cpu_percent"`
	MemoryUsedBytes  *uint64  `json:"memory_used_bytes"`
	MemoryTotalBytes *uint64  `json:"memory_total_bytes"`
	DiskUsedBytes    *uint64  `json:"disk_used_bytes"`
	DiskTotalBytes   *uint64  `json:"disk_total_bytes"`
}

type clusterNodeDatabaseResponse struct {
	Status    string `json:"status"`
	LatencyMS *int64 `json:"latency_ms"`
}

type clusterNodeTorResponse struct {
	Status       string  `json:"status"`
	OnionAddress *string `json:"onion_address"`
}

// APIClusterNodes returns the cluster node metadata used by administration.
func (h *AdminHandler) APIClusterNodes(w http.ResponseWriter, r *http.Request) {
	if h.clusterService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "admin_config.cluster_unavailable"))
		return
	}
	nodes, err := h.clusterService.ListNodes(r.Context())
	if err != nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "admin_config.cluster_nodes_load_failed"))
		return
	}
	result := make([]clusterNodeResponse, 0, len(nodes))
	for _, node := range nodes {
		result = append(result, clusterNodeResponseFrom(node))
	}
	jsonAdminOK(w, ClusterNodesResponse{Nodes: result})
}

// APIClusterNode returns a node's identity, status, uptime, and latest
// heartbeat telemetry.
func (h *AdminHandler) APIClusterNode(w http.ResponseWriter, r *http.Request) {
	if h.clusterService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "admin_config.cluster_unavailable"))
		return
	}
	node, err := h.clusterService.GetNode(r.Context(), chi.URLParam(r, "node"))
	if errors.Is(err, service.ErrClusterNodeNotFound) {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "admin_config.cluster_node_not_found"))
		return
	}
	if err != nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "admin_config.cluster_node_load_failed"))
		return
	}
	var telemetry clusterNodeHeartbeatTelemetry
	if node.SystemInfo != "" {
		if err := json.Unmarshal([]byte(node.SystemInfo), &telemetry); err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "admin_config.cluster_node_telemetry_invalid"))
			return
		}
	}
	fresh := !node.LastHeartbeat.IsZero() && time.Since(node.LastHeartbeat) <= 90*time.Second
	systemStatus := "healthy"
	if !fresh || telemetry.CPUPercent == nil || telemetry.MemoryUsedBytes == nil || telemetry.MemoryTotalBytes == nil || telemetry.DiskUsedBytes == nil || telemetry.DiskTotalBytes == nil {
		systemStatus = "degraded"
	}
	system := clusterNodeSystemResponse{
		Status: systemStatus, CPUPercent: telemetry.CPUPercent,
		MemoryUsedBytes: telemetry.MemoryUsedBytes, MemoryTotalBytes: telemetry.MemoryTotalBytes,
		DiskUsedBytes: telemetry.DiskUsedBytes, DiskTotalBytes: telemetry.DiskTotalBytes,
	}
	if !fresh {
		system.CPUPercent = nil
		system.MemoryUsedBytes = nil
		system.MemoryTotalBytes = nil
		system.DiskUsedBytes = nil
		system.DiskTotalBytes = nil
	}
	databaseStatus := "healthy"
	switch strings.ToLower(telemetry.DatabaseStatus) {
	case "connected", "healthy":
	case "unavailable":
		databaseStatus = "unavailable"
	case "", "degraded":
		databaseStatus = "degraded"
	default:
		databaseStatus = "degraded"
	}
	database := clusterNodeDatabaseResponse{Status: databaseStatus, LatencyMS: telemetry.DatabaseLatency}
	if database.Status == "healthy" && database.LatencyMS == nil {
		database.Status = "degraded"
	}
	if !fresh {
		database.Status = "degraded"
		database.LatencyMS = nil
	}
	torStatus := "unavailable"
	var onionAddress *string
	if fresh {
		switch strings.ToLower(telemetry.Tor.Status) {
		case "unavailable":
			torStatus = "unavailable"
		case "disabled":
			torStatus = "disabled"
		case "enabled", "healthy":
			torStatus = "enabled"
		case "":
			if telemetry.Tor.Enabled || telemetry.Tor.Running {
				torStatus = "enabled"
			}
		}
		if torStatus == "enabled" && telemetry.Tor.OnionAddress != "" {
			address := telemetry.Tor.OnionAddress
			onionAddress = &address
		} else if torStatus == "enabled" {
			torStatus = "unavailable"
		}
	}
	tor := clusterNodeTorResponse{Status: torStatus, OnionAddress: onionAddress}
	base := clusterNodeResponseFrom(node)
	respondJSON(w, http.StatusOK, clusterNodeDetailResponse{
		ID: base.ID, DisplayName: base.DisplayName, PublicURL: base.PublicURL,
		Hostname: base.Hostname, Version: base.Version, CommitHash: base.CommitHash,
		Status: base.Status, JoinedAt: base.JoinedAt, LastHeartbeat: base.LastHeartbeat,
		UptimeSeconds: base.UptimeSeconds, System: system, Database: database, Tor: tor,
	})
}

type clusterJoinTokenCreated struct {
	Token     string    `json:"token"`
	Hostname  string    `json:"hostname"`
	Label     string    `json:"label"`
	ExpiresAt time.Time `json:"expires_at"`
}

// ClusterJoinTokenCreatedResponse is the one-time token data returned by the API.
type ClusterJoinTokenCreatedResponse = clusterJoinTokenCreated

// APIClusterJoinToken creates a single-use token and returns its plaintext
// once to the authenticated administrator.
func (h *AdminHandler) APIClusterJoinToken(w http.ResponseWriter, r *http.Request) {
	if h.clusterService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "admin_config.cluster_unavailable"))
		return
	}
	if h.store == nil || !h.store.ClusterEnabled() {
		respondErrorCode(w, http.StatusConflict, "cluster_not_ready", i18n.Tr(r, "admin_config.cluster_unavailable"))
		return
	}
	request := struct {
		Hostname string `json:"hostname"`
		Label    string `json:"label"`
	}{}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	decodeErr := decoder.Decode(&request)
	if decodeErr != nil && decodeErr != io.EOF {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "admin_config.join_token_request_invalid"))
		return
	}
	if decodeErr == nil {
		if err := decoder.Decode(&struct{}{}); err != io.EOF {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "admin_config.join_token_request_invalid"))
			return
		}
	}
	actorID := apiActorID(r)
	createdBy := "api"
	if actorID != nil {
		createdBy = "admin:" + strconv.FormatInt(*actorID, 10)
	}
	hostname, hostErr := service.ValidateJoinHostname(request.Hostname)
	if hostErr != nil || len([]rune(strings.TrimSpace(request.Label))) > 80 {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "admin_config.join_token_request_invalid"))
		return
	}
	plaintext, token, err := h.clusterService.GenerateJoinTokenRecord(r.Context(), hostname, strings.TrimSpace(request.Label), createdBy)
	if err != nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "admin_config.join_token_failed"))
		return
	}
	result := clusterJoinTokenCreated{
		Token: plaintext, Hostname: token.Hostname, Label: token.Label,
		ExpiresAt: token.ExpiresAt.UTC(),
	}
	h.recordAudit(r, actorID, "cluster.token_generated", "cluster join token", "join token generated")
	respondJSON(w, http.StatusCreated, result)
}

func clusterNodeResponseFrom(node service.ClusterNode) clusterNodeResponse {
	return clusterNodeResponse{
		ID:            node.ID,
		DisplayName:   node.DisplayName,
		PublicURL:     node.PublicURL,
		Hostname:      node.Hostname,
		Version:       node.Version,
		CommitHash:    node.CommitHash,
		Status:        node.Status,
		JoinedAt:      node.JoinedAt.UTC().Format(time.RFC3339Nano),
		LastHeartbeat: node.LastHeartbeat.UTC().Format(time.RFC3339Nano),
		UptimeSeconds: max(node.UptimeSeconds, 0),
	}
}
