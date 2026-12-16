package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
)

// ClusterJoinHandler redeems a short-lived cluster token and returns the
// token-encrypted bootstrap payload to a version-matched node.
type ClusterJoinHandler struct {
	service   *service.ClusterService
	config    *config.ServerConfig
	configDir string
	version   string
}

func NewClusterJoinHandler(cluster *service.ClusterService, cfg *config.ServerConfig, configDir, version string) *ClusterJoinHandler {
	return &ClusterJoinHandler{service: cluster, config: cfg, configDir: configDir, version: version}
}

func (h *ClusterJoinHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		clusterJoinError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST is required")
		return
	}
	if r.TLS == nil && !strings.HasSuffix(strings.ToLower(r.Host), ".onion") {
		clusterJoinError(w, http.StatusUpgradeRequired, "https_required", "HTTPS is required")
		return
	}
	if h.service == nil || h.config == nil {
		clusterJoinError(w, http.StatusServiceUnavailable, "cluster_unavailable", "cluster bootstrap is unavailable")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8*1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var request struct {
		Token    string `json:"token"`
		Hostname string `json:"hostname"`
		Version  string `json:"version"`
	}
	if err := decoder.Decode(&request); err != nil {
		clusterJoinError(w, http.StatusBadRequest, "invalid_request", "request body is invalid")
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		clusterJoinError(w, http.StatusBadRequest, "invalid_request", "request body must contain one JSON object")
		return
	}
	request.Token = strings.TrimSpace(request.Token)
	hostname, err := service.ValidateJoinHostname(request.Hostname)
	request.Hostname = hostname
	if len(request.Token) != 37 || !strings.HasPrefix(request.Token, "node_") || err != nil {
		clusterJoinError(w, http.StatusBadRequest, "invalid_request", "token and hostname are required")
		return
	}
	if request.Version != h.version {
		clusterJoinError(w, http.StatusConflict, "version_mismatch", "joining node version must match this server")
		return
	}
	if err := h.service.ValidateAndConsume(r.Context(), request.Token, request.Hostname); err != nil {
		status, code, message := http.StatusUnauthorized, "join_rejected", "join token is invalid, expired, used, or locked"
		if errors.Is(err, service.ErrClusterNodeExists) || strings.Contains(err.Error(), "hostname already registered") {
			status, code, message = http.StatusConflict, "node_identity_exists", "node ID or hostname is already registered"
		} else if strings.Contains(err.Error(), "database unavailable") || strings.Contains(err.Error(), "lookup join token") {
			status, code, message = http.StatusServiceUnavailable, "cluster_unavailable", "cluster join is temporarily unavailable"
		}
		clusterJoinError(w, status, code, message)
		return
	}
	payload, err := h.service.BuildBootstrapPayload(r.Context(), h.config, h.configDir, request.Token, request.Hostname)
	if err != nil {
		clusterJoinError(w, http.StatusServiceUnavailable, "bootstrap_unavailable", "cluster bootstrap is unavailable")
		return
	}
	respondJSON(w, http.StatusOK, payload)
}

func clusterJoinError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Cache-Control", "no-store")
	_ = writeIndentedJSON(w, status, map[string]any{"ok": false, "error": map[string]string{"code": code, "message": message}})
}
