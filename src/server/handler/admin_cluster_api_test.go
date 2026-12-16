package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/store"
)

func TestAPIClusterNodesReturnsAdminNodeList(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	now := time.Date(2026, time.November, 30, 12, 0, 0, 0, time.UTC)
	_, err := st.ServerDB.Exec(`INSERT INTO srv_nodes
		(id,hostname,ip_address,version,commit_hash,status,joined_at,last_heartbeat,uptime_seconds,system_info)
		VALUES(?,?,?,?,?,?,?,?,?, '{}')`, "node-1", "node-one", "192.0.2.5", "1.2.3", "abc123", "healthy", now, now, 456)
	if err != nil {
		t.Fatalf("insert node: %v", err)
	}

	response := httptest.NewRecorder()
	h.APIClusterNodes(response, httptest.NewRequest("GET", "/api/v1/server/admin/nodes", nil))
	if response.Code != 200 {
		t.Fatalf("status = %d, want 200: %s", response.Code, response.Body.String())
	}
	var body struct {
		OK   bool `json:"ok"`
		Data struct {
			Nodes []clusterNodeResponse `json:"nodes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !body.OK || len(body.Data.Nodes) != 1 {
		t.Fatalf("response = %#v, want one node in successful envelope", body)
	}
	node := body.Data.Nodes[0]
	if node.ID != "node-1" || node.Hostname != "node-one" || node.Status != "healthy" || node.Version != "1.2.3" {
		t.Fatalf("node = %#v, want inserted node metadata", node)
	}
	if node.LastHeartbeat != now.Format(time.RFC3339Nano) {
		t.Errorf("last_heartbeat = %q, want %q", node.LastHeartbeat, now.Format(time.RFC3339Nano))
	}
	if node.UptimeSeconds != 456 {
		t.Errorf("uptime_seconds = %d, want persisted value 456", node.UptimeSeconds)
	}
}

func TestAPIClusterNodeReturnsDetailTelemetry(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	lastSeen := time.Now().UTC().Truncate(time.Second)
	systemInfo := `{"cpu_usage_percent":12.5,"memory_total_bytes":2048,"memory_used_bytes":1024,"disk_total_bytes":4096,"disk_used_bytes":2048,"database_status":"connected","database_latency_ms":2,"tor":{"enabled":true,"running":true,"status":"healthy","onion_address":"example.onion"}}`
	_, err := st.ServerDB.Exec(`INSERT INTO srv_nodes
		(id,hostname,ip_address,version,commit_hash,status,joined_at,last_heartbeat,uptime_seconds,system_info)
		VALUES(?,?,?,?,?,?,?,?,?,?)`, "node-detail", "detail-host", "192.0.2.7", "1.2.3", "def456", "healthy", lastSeen, lastSeen, 3600, systemInfo)
	if err != nil {
		t.Fatalf("insert node: %v", err)
	}
	request := withChiParam(httptest.NewRequest("GET", "/api/v1/server/admin/nodes/node-detail", nil), "node", "node-detail")
	response := httptest.NewRecorder()
	h.APIClusterNode(response, request)
	if response.Code != 200 {
		t.Fatalf("status = %d, want 200: %s", response.Code, response.Body.String())
	}
	var body struct {
		OK   bool                      `json:"ok"`
		Data clusterNodeDetailResponse `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !body.OK || body.Data.ID != "node-detail" || body.Data.Hostname != "detail-host" || body.Data.UptimeSeconds != 3600 {
		t.Fatalf("node detail = %#v, want node metadata and uptime", body.Data)
	}
	var system, database, tor map[string]any
	if err := json.Unmarshal(body.Data.System, &system); err != nil {
		t.Fatalf("decode system telemetry: %v", err)
	}
	if err := json.Unmarshal(body.Data.Database, &database); err != nil {
		t.Fatalf("decode database telemetry: %v", err)
	}
	if err := json.Unmarshal(body.Data.Tor, &tor); err != nil {
		t.Fatalf("decode Tor telemetry: %v", err)
	}
	if system["status"] != "healthy" || system["cpu_percent"] != 12.5 {
		t.Errorf("system = %v, want healthy status and 12.5 cpu_percent", system)
	}
	if database["status"] != "healthy" || database["latency_ms"] != float64(2) {
		t.Errorf("database = %v, want healthy status and 2ms latency", database)
	}
	if tor["status"] != "enabled" || tor["onion_address"] != "example.onion" {
		t.Errorf("tor = %v, want enabled status and public onion address", tor)
	}
}

func TestAPIClusterJoinTokenReturnsPlaintextOnceAndStoresHash(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	cache := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	t.Cleanup(func() { _ = cache.Close() })
	clusterStore := store.NewTestClusterStoreFromStore(st, "postgres", "redis", cache)
	h.store = clusterStore
	h.clusterService = service.NewClusterService(clusterStore)
	request := httptest.NewRequest("POST", "/api/v1/server/admin/nodes/tokens", strings.NewReader(`{"hostname":"EDGE-WEST.EXAMPLE.COM","label":"  edge-west  "}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APIClusterJoinToken(response, request)
	if response.Code != 201 {
		t.Fatalf("status = %d, want 201: %s", response.Code, response.Body.String())
	}
	var body struct {
		OK   bool                    `json:"ok"`
		Data clusterJoinTokenCreated `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !body.OK || body.Data.Token == "" || body.Data.Hostname != "edge-west.example.com" || body.Data.Label != "edge-west" || body.Data.ExpiresAt.IsZero() {
		t.Fatalf("response = %#v, expected token metadata and one-time plaintext", body)
	}
	var storedHash string
	if err := st.ServerDB.QueryRow(`SELECT token_hash FROM srv_cluster_join_tokens WHERE hostname = ?`, body.Data.Hostname).Scan(&storedHash); err != nil {
		t.Fatalf("read stored token hash: %v", err)
	}
	if storedHash == body.Data.Token {
		t.Fatal("join token plaintext was stored instead of its hash")
	}
	if err := h.clusterService.ValidateAndConsume(request.Context(), body.Data.Token, body.Data.Hostname); err != nil {
		t.Fatalf("consume generated token: %v", err)
	}
	if err := h.clusterService.ValidateAndConsume(request.Context(), body.Data.Token, body.Data.Hostname); err == nil {
		t.Fatal("replayed join token was accepted")
	}
}

func TestAPIClusterJoinTokenRequiresClusterReadiness(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	request := httptest.NewRequest("POST", "/api/v1/server/admin/nodes/tokens", strings.NewReader(`{"hostname":"edge-west.example.com"}`))
	response := httptest.NewRecorder()
	h.APIClusterJoinToken(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"error": "cluster_not_ready"`) {
		t.Fatalf("response = %d %s, want stable cluster_not_ready conflict", response.Code, response.Body.String())
	}
}

func TestAPIClusterJoinTokenRequiresValidHostname(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	cache := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	t.Cleanup(func() { _ = cache.Close() })
	clusterStore := store.NewTestClusterStoreFromStore(st, "postgres", "redis", cache)
	h.store = clusterStore
	h.clusterService = service.NewClusterService(clusterStore)
	for _, body := range []string{
		`{"label":"missing hostname"}`,
		`{"hostname":"bad_name.example"}`,
		`{"hostname":"host.example:443"}`,
	} {
		request := httptest.NewRequest("POST", "/api/v1/server/admin/nodes/tokens", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		h.APIClusterJoinToken(response, request)
		if response.Code != http.StatusUnprocessableEntity {
			t.Errorf("body %s status = %d, want 422: %s", body, response.Code, response.Body.String())
		}
	}
	var count int
	if err := st.ServerDB.QueryRow(`SELECT COUNT(*) FROM srv_cluster_join_tokens`).Scan(&count); err != nil {
		t.Fatalf("count join tokens: %v", err)
	}
	if count != 0 {
		t.Fatalf("invalid requests created %d join tokens", count)
	}
}
