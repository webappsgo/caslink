package handler

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/store"
)

func clusterLifecycleHandler(t *testing.T) (*AdminHandler, *service.AuthService, *store.Store) {
	t.Helper()
	h, auth, baseStore := newAdminTestHandler(t)
	cache := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	t.Cleanup(func() { _ = cache.Close() })
	clusterStore := store.NewTestClusterStoreFromStore(baseStore, "postgres", "redis", cache)
	if _, err := clusterStore.ServerDB.Exec(`CREATE TABLE IF NOT EXISTS srv_secrets (key TEXT PRIMARY KEY,value_enc TEXT NOT NULL,version BIGINT NOT NULL DEFAULT 1,updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,updated_by TEXT NOT NULL)`); err != nil {
		t.Fatalf("create shared cluster secrets table: %v", err)
	}
	if _, err := clusterStore.ServerDB.Exec(`CREATE TABLE IF NOT EXISTS srv_replica_acks (node_id TEXT NOT NULL,replica TEXT NOT NULL,acked_seq INTEGER,updated_at TEXT NOT NULL,PRIMARY KEY(node_id,replica))`); err != nil {
		t.Fatalf("create shared replica acknowledgements table: %v", err)
	}
	h.store = clusterStore
	h.clusterService = service.NewClusterService(clusterStore)
	h.clusterService.SetConfigDir(h.configDir)
	h.clusterService.SetDataDir(t.TempDir())
	return h, auth, clusterStore
}

func writeClusterRemovalFiles(t *testing.T, configDir string) []string {
	t.Helper()
	encryptionKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sharedValues := []string{uuid.NewString(), uuid.NewString(), encryptionKey}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  database:\n    driver: postgres\n    host: db.example.test\n  cache:\n    type: redis\n    host: cache.example.test\n"), 0600); err != nil {
		t.Fatalf("write server configuration: %v", err)
	}
	secrets := "db:\n  password: " + sharedValues[0] + "\ncache:\n  password: " + sharedValues[1] + "\nserver:\n  operator_token: " + uuid.NewString() + "\nsecurity:\n  encryption_key: " + sharedValues[2] + "\n  encryption_key_version: 3\n"
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte(secrets), 0600); err != nil {
		t.Fatalf("write secrets configuration: %v", err)
	}
	return sharedValues
}

func seedClusterRemovalState(t *testing.T, st *store.Store, nodeID string) {
	t.Helper()
	now := time.Now().UTC()
	if _, err := st.ServerDB.Exec(`INSERT INTO srv_nodes(id,hostname,status,joined_at,last_heartbeat,system_info,installation_secret_version) VALUES(?,?,'healthy',?,?,'{}',3)`, nodeID, nodeID, now, now); err != nil {
		t.Fatalf("insert cluster node: %v", err)
	}
	if _, err := st.ServerDB.Exec(`INSERT INTO app_secrets(name,value,version,updated_at) VALUES('installation_secret','secret',4,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,version=excluded.version,updated_at=excluded.updated_at`, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("seed shared secret: %v", err)
	}
}

func TestClusterJoinHandlerValidatesTransportAndRequestBeforeTokenUse(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	cluster := service.NewClusterService(st)
	handler := NewClusterJoinHandler(cluster, h.cfg, h.configDir, "1.2.3")
	token, err := cluster.GenerateJoinToken(t.Context(), "node-b.example.com", "contract", "node-a")
	if err != nil {
		t.Fatalf("generate join token: %v", err)
	}
	tokens, err := cluster.ListJoinTokens(t.Context(), 50)
	if err != nil || len(tokens) != 1 {
		t.Fatalf("list generated join token: count=%d err=%v", len(tokens), err)
	}
	validBody := `{"token":"` + token + `","hostname":"node-b.example.com","version":"1.2.3"}`

	cases := []struct {
		name   string
		method string
		target string
		body   string
		status int
	}{
		{"method", http.MethodGet, "https://cluster.example.test/join", "", http.StatusMethodNotAllowed},
		{"transport", http.MethodPost, "http://cluster.example.test/join", validBody, http.StatusUpgradeRequired},
		{"malformed JSON", http.MethodPost, "https://cluster.example.test/join", "{", http.StatusBadRequest},
		{"multiple JSON values", http.MethodPost, "https://cluster.example.test/join", validBody + ` {}`, http.StatusBadRequest},
		{"unknown field", http.MethodPost, "https://cluster.example.test/join", `{"token":"` + token + `","node_id":"node-b","hostname":"node-b.example.com","version":"1.2.3"}`, http.StatusBadRequest},
		{"invalid hostname", http.MethodPost, "https://cluster.example.test/join", `{"token":"` + token + `","hostname":"bad_hostname","version":"1.2.3"}`, http.StatusBadRequest},
		{"version mismatch", http.MethodPost, "https://cluster.example.test/join", `{"token":"` + token + `","hostname":"node-b.example.com","version":"different"}`, http.StatusConflict},
		{"hostname mismatch", http.MethodPost, "https://cluster.example.test/join", `{"token":"` + token + `","hostname":"other.example.com","version":"1.2.3"}`, http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(tc.method, tc.target, strings.NewReader(tc.body))
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != tc.status {
				t.Fatalf("status = %d, want %d; body=%s", response.Code, tc.status, response.Body.String())
			}
			if response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", response.Header().Get("Cache-Control"))
			}
		})
	}
	var usedAt sql.NullTime
	if err := st.ServerDB.QueryRow(`SELECT used_at FROM srv_cluster_join_tokens WHERE id=?`, tokens[0].ID).Scan(&usedAt); err != nil {
		t.Fatalf("query join token state: %v", err)
	}
	if usedAt.Valid {
		t.Fatal("invalid transport or request consumed the join token")
	}
}

func TestClusterJoinHostAllowsHTTPOnlyForPrivateTargets(t *testing.T) {
	for _, test := range []struct {
		host string
		want bool
	}{
		{host: "127.0.0.1:8443", want: true},
		{host: "[::1]:8443", want: true},
		{host: "10.2.3.4", want: true},
		{host: "fd00::10", want: true},
		{host: "primary:8443", want: true},
		{host: "primary", want: true},
		{host: "8.8.8.8:8443", want: false},
		{host: "primary.example.com", want: false},
		{host: "primary:bad", want: false},
	} {
		t.Run(test.host, func(t *testing.T) {
			if got := clusterJoinHostAllowsHTTP(test.host); got != test.want {
				t.Fatalf("clusterJoinHostAllowsHTTP(%q) = %t, want %t", test.host, got, test.want)
			}
		})
	}
}

func TestClusterJoinTokenDeliveryCookieIsConsumedOnce(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	adminCookie := seedAdminSession(t, h, auth)
	token, err := h.clusterService.GenerateJoinToken(t.Context(), "node.example.com", "delivery", "admin")
	if err != nil {
		t.Fatalf("generate delivery token: %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/admin/nodes/add?status=token", nil)
	request.AddCookie(adminCookie)
	request.AddCookie(&http.Cookie{Name: clusterJoinTokenDeliveryCookie, Value: token})
	response := httptest.NewRecorder()
	h.ConfigClusterAdd(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), token) {
		t.Fatalf("first delivery response did not reveal token: status=%d", response.Code)
	}
	cleared := false
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == clusterJoinTokenDeliveryCookie && cookie.MaxAge < 0 && cookie.Value == "" {
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("token delivery cookie was not cleared after display")
	}
	second := httptest.NewRecorder()
	secondRequest := httptest.NewRequest(http.MethodGet, "/server/admin/nodes/add?status=token", nil)
	secondRequest.AddCookie(adminCookie)
	h.ConfigClusterAdd(second, secondRequest)
	if strings.Contains(second.Body.String(), token) {
		t.Fatal("second page load repeated the one-time token")
	}
}

func TestClusterJoinHandlerReturnsEncryptedPayloadAndConsumesToken(t *testing.T) {
	h, _, st := clusterLifecycleHandler(t)
	databasePassword := uuid.NewString()
	cachePassword := uuid.NewString()
	encryptionKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	h.cfg.Server.Database.Password = databasePassword
	h.cfg.Server.Database.Driver = "postgres"
	h.cfg.Server.Database.Host = "db.example.test"
	h.cfg.Server.Database.Cache.Password = cachePassword
	h.cfg.Server.Database.Cache.Type = "redis"
	h.cfg.Server.Database.Cache.Host = "cache.example.test"
	h.cfg.Server.Security.EncryptionKey = encryptionKey
	h.cfg.Server.Security.EncryptionKeyVersion = 1
	if err := os.MkdirAll(filepath.Join(h.configDir, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.configDir, "server.d", "app.yml"), []byte("app:\n  label: shared\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cluster := h.clusterService
	cluster.SetLocalIdentity(service.NodeIdentity{ID: "node-a"})
	if _, err := cluster.InitializeClusterState(t.Context(), "Caslink", ""); err != nil {
		t.Fatalf("initialize cluster state: %v", err)
	}
	token, err := cluster.GenerateJoinToken(t.Context(), "node-b.example.com", "contract", "node-a")
	if err != nil {
		t.Fatalf("generate join token: %v", err)
	}
	tokens, err := cluster.ListJoinTokens(t.Context(), 50)
	if err != nil || len(tokens) != 1 {
		t.Fatalf("list generated join token: count=%d err=%v", len(tokens), err)
	}
	handler := NewClusterJoinHandler(cluster, h.cfg, h.configDir, "1.2.3")
	body := `{"token":"` + token + `","hostname":"node-b.example.com","version":"1.2.3"}`
	request := httptest.NewRequest(http.MethodPost, "https://cluster.example.test/join", strings.NewReader(body))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("join status = %d, want 200: %s", response.Code, response.Body.String())
	}
	var result struct {
		OK   bool                            `json:"ok"`
		Data service.ClusterBootstrapPayload `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode bootstrap response: %v", err)
	}
	if !result.OK || result.Data.Database.PasswordEncrypted == "" || result.Data.Cache.PasswordEncrypted == "" || result.Data.Encryption.KeyEncrypted == "" || result.Data.Encryption.KeyVersion != 1 || result.Data.TLSFiles.Encrypted == "" {
		t.Fatalf("bootstrap response is incomplete or exposes missing encrypted payloads: %+v", result)
	}
	if strings.Contains(response.Body.String(), `"secrets"`) || strings.Contains(response.Body.String(), `"app_secrets"`) {
		t.Fatalf("bootstrap response includes secrets that must come from the shared database: %s", response.Body.String())
	}
	for _, forbidden := range []string{`"shared_files"`, `"suggested_id"`, `"node_id"`, `"display_name"`, `"public_url"`} {
		if strings.Contains(response.Body.String(), forbidden) {
			t.Fatalf("bootstrap response contains forbidden field %s: %s", forbidden, response.Body.String())
		}
	}
	if result.Data.TokenID != tokens[0].ID {
		t.Fatalf("bootstrap token ID = %q, want consumed token row %q", result.Data.TokenID, tokens[0].ID)
	}
	if strings.Contains(response.Body.String(), databasePassword) || strings.Contains(response.Body.String(), cachePassword) {
		t.Fatal("bootstrap response exposed plaintext connection credentials")
	}
	var usedBy sql.NullString
	if err := st.ServerDB.QueryRow(`SELECT used_by FROM srv_cluster_join_tokens WHERE id=? AND used_at IS NOT NULL`, tokens[0].ID).Scan(&usedBy); err != nil {
		t.Fatalf("join token was not consumed: %v", err)
	}
	if usedBy.Valid {
		t.Fatalf("existing node set used_by before the joining node registered itself: %q", usedBy.String)
	}
}

func TestClusterJoinHandlerAllowsTokenlessAPIKeyBootstrap(t *testing.T) {
	h, _, st := clusterLifecycleHandler(t)
	key := strings.Repeat("K", 64)
	encryptionKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	h.cfg.Server.Database.Driver = "postgres"
	h.cfg.Server.Database.Host = "db.example.test"
	h.cfg.Server.Database.Cache.Type = "redis"
	h.cfg.Server.Database.Cache.Host = "cache.example.test"
	h.cfg.Server.Security.EncryptionKey = encryptionKey
	h.cfg.Server.Security.EncryptionKeyVersion = 1
	if err := os.MkdirAll(filepath.Join(h.configDir, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.configDir, "server.d", "app.yml"), []byte("app:\n  label: shared\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cluster := h.clusterService
	cluster.SetLocalIdentity(service.NodeIdentity{ID: "node-a"})
	if _, err := cluster.InitializeClusterState(t.Context(), "Caslink", key); err != nil {
		t.Fatalf("initialize cluster state: %v", err)
	}
	if _, err := cluster.BuildBootstrapPayload(t.Context(), h.cfg, h.configDir, key, "node-b.example.com"); err != nil {
		t.Fatalf("build automated cluster bootstrap payload: %v", err)
	}
	handler := NewClusterJoinHandler(cluster, h.cfg, h.configDir, "1.2.3")
	request := httptest.NewRequest(http.MethodPost, "https://cluster.example.test/join", strings.NewReader(`{"hostname":"node-b.example.com","version":"1.2.3"}`))
	request.Header.Set("Authorization", "Bearer "+key)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("tokenless API-key join status = %d, want 200: %s", response.Code, response.Body.String())
	}
	var result struct {
		OK   bool                            `json:"ok"`
		Data service.ClusterBootstrapPayload `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode automated bootstrap response: %v", err)
	}
	if !result.OK || result.Data.Cluster.ID == "" || result.Data.TokenID != "" || result.Data.Encryption.KeyEncrypted == "" || result.Data.Encryption.KeyVersion != 1 {
		t.Fatalf("automated bootstrap response = %+v", result)
	}
	if strings.Contains(response.Body.String(), `"secrets"`) || strings.Contains(response.Body.String(), `"app_secrets"`) {
		t.Fatalf("automated bootstrap response includes secrets that must come from the shared database: %s", response.Body.String())
	}
	if strings.Contains(response.Body.String(), key) {
		t.Fatal("automated bootstrap response exposed the cluster API key")
	}
	var tokenCount int
	if err := st.ServerDB.QueryRow(`SELECT COUNT(*) FROM srv_cluster_join_tokens`).Scan(&tokenCount); err != nil {
		t.Fatal(err)
	}
	if tokenCount != 0 {
		t.Fatalf("tokenless API-key bootstrap created %d join-token rows", tokenCount)
	}
}

func TestAPIClusterLeaveRequiresClusterAndRemovesOnlyCurrentNode(t *testing.T) {
	h, _, baseStore := newAdminTestHandler(t)
	standalone := httptest.NewRecorder()
	h.APIClusterLeave(standalone, httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/nodes/leave", nil))
	if standalone.Code != http.StatusConflict {
		t.Fatalf("standalone leave status = %d, want 409", standalone.Code)
	}
	var standaloneError struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(standalone.Body.Bytes(), &standaloneError); err != nil || standaloneError.Error != "NOT_CLUSTERED" {
		t.Fatalf("standalone leave error = %+v, err=%v", standaloneError, err)
	}

	cache := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	t.Cleanup(func() { _ = cache.Close() })
	clusterStore := store.NewTestClusterStoreFromStore(baseStore, "postgres", "redis", cache)
	if _, err := clusterStore.ServerDB.Exec(`CREATE TABLE IF NOT EXISTS srv_replica_acks (node_id TEXT NOT NULL,replica TEXT NOT NULL,acked_seq INTEGER,updated_at TEXT NOT NULL,PRIMARY KEY(node_id,replica))`); err != nil {
		t.Fatalf("create shared replica acknowledgements table: %v", err)
	}
	h.store = clusterStore
	h.clusterService = service.NewClusterService(clusterStore)
	h.clusterService.SetConfigDir(h.configDir)
	h.clusterService.SetDataDir(t.TempDir())
	sharedValues := writeClusterRemovalFiles(t, h.configDir)
	nodeID := service.ClusterNodeID()
	seedClusterRemovalState(t, clusterStore, nodeID)
	if _, err := h.clusterService.PrepareStandaloneExport(t.Context()); err != nil {
		t.Fatalf("prepare standalone export: %v", err)
	}
	if err := h.clusterService.DiscardClusterLeaveStage(); err != nil {
		t.Fatalf("discard validation export: %v", err)
	}

	invalidRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/nodes/leave", strings.NewReader(`{"confirm":" LEAVE "}`))
	invalidRequest = withBearer(invalidRequest, &service.TokenRecord{OwnerType: "admin", OwnerID: 1})
	invalidResponse := httptest.NewRecorder()
	h.APIClusterLeave(invalidResponse, invalidRequest)
	if invalidResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("leave with non-exact confirmation status = %d, want 422", invalidResponse.Code)
	}
	var nodeCount int
	if err := clusterStore.ServerDB.QueryRow(`SELECT COUNT(*) FROM srv_nodes WHERE id=?`, nodeID).Scan(&nodeCount); err != nil || nodeCount != 1 {
		t.Fatalf("invalid confirmation changed cluster membership: nodes=%d err=%v", nodeCount, err)
	}
	adminRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/nodes/leave", strings.NewReader(`{"confirm":"LEAVE"}`))
	adminRequest.Header.Set("Content-Type", "application/json")
	adminRequest = withBearer(adminRequest, &service.TokenRecord{OwnerType: "admin", OwnerID: 1})
	response := httptest.NewRecorder()
	h.APIClusterLeave(response, adminRequest)
	if response.Code != http.StatusOK {
		t.Fatalf("admin leave status = %d, want 200: %s", response.Code, response.Body.String())
	}
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			NodeID   string                         `json:"node_id"`
			Mode     string                         `json:"mode"`
			Exported []store.ClusterExportCount     `json:"exported"`
			Excluded []service.ClusterLeaveExcluded `json:"excluded"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || !result.OK || result.Data.NodeID != nodeID || result.Data.Mode != "standalone" || len(result.Data.Exported) == 0 || len(result.Data.Excluded) == 0 {
		t.Fatalf("leave response = %q, decoded=%+v, err=%v", response.Body.String(), result, err)
	}
	assertClusterRemovalApplied(t, clusterStore, h.configDir, nodeID, sharedValues)
}

func TestClusterLeaveRecoversAfterSharedRemovalBeforeLocalCleanup(t *testing.T) {
	h, _, st := clusterLifecycleHandler(t)
	writeClusterRemovalFiles(t, h.configDir)
	nodeID := service.ClusterNodeID()
	seedClusterRemovalState(t, st, nodeID)
	if _, err := h.clusterService.PrepareStandaloneExport(t.Context()); err != nil {
		t.Fatalf("prepare standalone export: %v", err)
	}
	if err := h.clusterService.MarkClusterLeaveRemovalStarted(); err != nil {
		t.Fatalf("mark leave removal started: %v", err)
	}
	if err := h.clusterService.RemoveSelf(t.Context(), nodeID); err != nil {
		t.Fatalf("remove node from shared cluster: %v", err)
	}
	completed, err := h.clusterService.CompletePendingClusterLeave()
	if err != nil || !completed {
		t.Fatalf("recover standalone export = %v, err=%v", completed, err)
	}
	completed, err = h.clusterService.CompletePendingClusterLeave()
	if err != nil || completed {
		t.Fatalf("repeat local recovery = %v, err=%v; want no-op", completed, err)
	}
	cfg, err := config.LoadServerConfigFromDir(h.configDir)
	if err != nil || cfg.Server.Database.Driver != "sqlite" || config.ClusterRemovalPending(h.configDir) {
		t.Fatalf("recovered configuration = %#v, pending=%v, err=%v", cfg, config.ClusterRemovalPending(h.configDir), err)
	}
}

func TestAPIClusterLeaveGatesNodeWhenLocalCleanupFails(t *testing.T) {
	h, _, st := clusterLifecycleHandler(t)
	nodeID := service.ClusterNodeID()
	writeClusterRemovalFiles(t, h.configDir)
	seedClusterRemovalState(t, st, nodeID)
	pgpPath := filepath.Join(h.configDir, "security", "pgp.priv.asc.enc")
	if err := os.MkdirAll(filepath.Dir(pgpPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(pgpPath, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pgpPath, "sentinel"), []byte("key"), 0600); err != nil {
		t.Fatal(err)
	}
	gated := false
	h.SetClusterRemovalGate(func() { gated = true })
	restarted := make(chan struct{}, 1)
	h.SetRestartCallback(func() { restarted <- struct{}{} })
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/nodes/leave", strings.NewReader(`{"confirm":"LEAVE"}`))
	request.Header.Set("Content-Type", "application/json")
	request = withBearer(request, &service.TokenRecord{OwnerType: "admin", OwnerID: 1})
	response := httptest.NewRecorder()
	h.APIClusterLeave(response, request)
	if response.Code != http.StatusInternalServerError {
		t.Fatalf("leave status = %d, want 500: %s", response.Code, response.Body.String())
	}
	var leaveError struct {
		Error   string            `json:"error"`
		Details map[string]string `json:"details"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &leaveError); err != nil || leaveError.Error != "SERVER_ERROR" || leaveError.Details["step"] != "local" {
		t.Fatalf("local leave failure envelope = %+v, err=%v", leaveError, err)
	}
	if !gated || !config.ClusterRemovalPending(h.configDir) {
		t.Fatal("node was not gated after local cleanup failed")
	}
	select {
	case <-restarted:
	case <-time.After(2 * time.Second):
		t.Fatal("cleanup failure did not request a process restart")
	}
}

func TestAPIClusterLeaveRejectsConcurrentRequest(t *testing.T) {
	h, _, _ := clusterLifecycleHandler(t)
	if !h.beginClusterLeave() {
		t.Fatal("could not mark the first leave in progress")
	}
	defer h.endClusterLeave()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/nodes/leave", strings.NewReader(`{"confirm":"LEAVE"}`))
	request = withBearer(request, &service.TokenRecord{OwnerType: "admin", OwnerID: 1})
	response := httptest.NewRecorder()
	h.APIClusterLeave(response, request)
	if response.Code != http.StatusConflict {
		t.Fatalf("concurrent leave status = %d, want 409", response.Code)
	}
	var leaveError struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &leaveError); err != nil || leaveError.Error != "LEAVE_IN_PROGRESS" {
		t.Fatalf("concurrent leave error = %+v, err=%v", leaveError, err)
	}
}

func TestConfigClusterRemoveSelfRequiresAdminAndReturnsToStandalone(t *testing.T) {
	h, auth, st := clusterLifecycleHandler(t)
	sharedValues := writeClusterRemovalFiles(t, h.configDir)
	nodeID := service.ClusterNodeID()
	seedClusterRemovalState(t, st, nodeID)
	if _, err := h.clusterService.PrepareStandaloneExport(t.Context()); err != nil {
		t.Fatalf("prepare web standalone export: %v", err)
	}
	if err := h.clusterService.DiscardClusterLeaveStage(); err != nil {
		t.Fatalf("discard web validation export: %v", err)
	}

	cookie := seedAdminSession(t, h, auth)
	restarted := make(chan struct{}, 1)
	h.SetRestartCallback(func() { restarted <- struct{}{} })
	missingConfirmation := httptest.NewRecorder()
	missingRequest := httptest.NewRequest(http.MethodPost, "/server/admin/nodes/remove", nil)
	missingRequest.AddCookie(cookie)
	h.ConfigClusterRemoveSelf(missingConfirmation, missingRequest)
	if missingConfirmation.Code != http.StatusSeeOther || missingConfirmation.Header().Get("Location") != "/server/admin/nodes/remove?error=confirm" {
		t.Fatalf("removal without confirmation status/location = %d/%q", missingConfirmation.Code, missingConfirmation.Header().Get("Location"))
	}
	review := httptest.NewRecorder()
	reviewRequest := httptest.NewRequest(http.MethodGet, "/server/admin/nodes/remove?error=confirm", nil)
	reviewRequest.AddCookie(cookie)
	h.ConfigClusterRemoveSelf(review, reviewRequest)
	for _, want := range []string{
		`<dialog open`,
		i18n.T("en", "admin_config.cluster_remove_security_warning"),
		i18n.T("en", "admin_config.cluster_remove_rotate_steps"),
		i18n.T("en", "admin_config.cluster_remove_rotate_installation"),
		i18n.T("en", "admin_config.cluster_remove_rotate_password"),
		i18n.T("en", "admin_config.cluster_remove_rotate_pgp"),
		`name="csrf_token"`, `name="confirm" type="text"`,
		i18n.T("en", "admin_config.cluster_remove_confirm_required"),
	} {
		if !strings.Contains(review.Body.String(), want) {
			t.Errorf("removal confirmation missing %q: %s", want, review.Body.String())
		}
	}
	authorized := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/server/admin/nodes/remove", strings.NewReader("confirm=LEAVE"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	h.ConfigClusterRemoveSelf(authorized, request)
	if authorized.Code != http.StatusSeeOther || authorized.Header().Get("Location") != "/server/admin/nodes" {
		t.Fatalf("authenticated removal response = %d location=%q", authorized.Code, authorized.Header().Get("Location"))
	}
	var reportCookie *http.Cookie
	for _, cookie := range authorized.Result().Cookies() {
		if cookie.Name == "caslink_cluster_leave_report" {
			reportCookie = cookie
		}
	}
	if reportCookie == nil {
		t.Fatal("successful web leave did not set the export report cookie")
	}
	nodesPage := httptest.NewRecorder()
	nodesRequest := httptest.NewRequest(http.MethodGet, "/server/admin/nodes", nil)
	nodesRequest.AddCookie(reportCookie)
	nodesRequest.AddCookie(cookie)
	h.ConfigClusterNodes(nodesPage, nodesRequest)
	if !strings.Contains(nodesPage.Body.String(), i18n.T("en", "admin_config.cluster_leave_report_title")) || !strings.Contains(nodesPage.Body.String(), "app_secrets") {
		t.Fatalf("nodes page did not display export report: %s", nodesPage.Body.String())
	}
	assertClusterRemovalApplied(t, st, h.configDir, nodeID, sharedValues)
	select {
	case <-restarted:
	case <-time.After(2 * time.Second):
		t.Fatal("cluster removal did not request a process restart")
	}
}

func assertClusterRemovalApplied(t *testing.T, st *store.Store, configDir, nodeID string, sharedValues []string) {
	t.Helper()
	var nodes, revocations int
	if err := st.ServerDB.QueryRow(`SELECT COUNT(*) FROM srv_nodes WHERE id=?`, nodeID).Scan(&nodes); err != nil {
		t.Fatal(err)
	}
	if err := st.ServerDB.QueryRow(`SELECT COUNT(*) FROM app_secret_revocations WHERE node_id=? AND name='installation_secret' AND version=3`, nodeID).Scan(&revocations); err != nil {
		t.Fatal(err)
	}
	if nodes != 0 || revocations != 1 {
		t.Fatalf("removal state: node rows=%d revocation rows=%d, want 0 and 1", nodes, revocations)
	}
	cfg, err := config.LoadServerConfigFromDir(configDir)
	if err != nil {
		t.Fatalf("load standalone configuration: %v", err)
	}
	if cfg.Server.Database.Driver != "sqlite" || cfg.Server.Cache.Type != "memory" {
		serverConfig, _ := os.ReadFile(filepath.Join(configDir, "server.yml"))
		clusterConfig, _ := os.ReadFile(filepath.Join(configDir, "server.d", "cluster.yml"))
		t.Fatalf("standalone database/cache = %q/%q, want sqlite/memory; server.yml=%s cluster.yml=%s", cfg.Server.Database.Driver, cfg.Server.Cache.Type, serverConfig, clusterConfig)
	}
	if config.ClusterRemovalPending(configDir) {
		t.Fatal("completed self-removal still has an in-progress removal marker")
	}
	secrets, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range sharedValues {
		if strings.Contains(string(secrets), secret) {
			t.Errorf("standalone secrets still contain shared value %q", secret)
		}
	}
}

func TestClusterJoinBootstrapOmitsLocalFilesAndLegacyIdentity(t *testing.T) {
	h, _, st := clusterLifecycleHandler(t)
	encryptionKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	h.cfg.Server.Security.EncryptionKey = encryptionKey
	cluster := service.NewClusterService(st)
	cluster.SetLocalIdentity(service.NodeIdentity{ID: "node-a"})
	if _, err := cluster.InitializeClusterState(t.Context(), "Caslink", ""); err != nil {
		t.Fatalf("initialize cluster state: %v", err)
	}
	token, err := cluster.GenerateJoinToken(t.Context(), "node-b.example.com", "bootstrap-contract", "node-a")
	if err != nil {
		t.Fatal(err)
	}
	handler := NewClusterJoinHandler(cluster, h.cfg, h.configDir, "1.2.3")
	body := `{"token":"` + token + `","hostname":"node-b.example.com","version":"1.2.3"}`
	request := httptest.NewRequest(http.MethodPost, "https://cluster.example.test/join", strings.NewReader(body))
	response := httptest.NewRecorder()
	NewClusterJoinHandler(nil, h.cfg, h.configDir, "1.2.3").ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil cluster service status = %d, want 503", response.Code)
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("bootstrap status = %d, want 200: %s", response.Code, response.Body.String())
	}
	for _, forbidden := range []string{`"shared_files"`, `"suggested_id"`, `"node_id"`, `"display_name"`, `"public_url"`} {
		if strings.Contains(response.Body.String(), forbidden) {
			t.Fatalf("bootstrap response contains forbidden field %s: %s", forbidden, response.Body.String())
		}
	}
	var usedAt sql.NullTime
	tokens, err := cluster.ListJoinTokens(t.Context(), 50)
	if err != nil || len(tokens) != 1 {
		t.Fatalf("list generated join token: count=%d err=%v", len(tokens), err)
	}
	if err := st.ServerDB.QueryRow(`SELECT used_at FROM srv_cluster_join_tokens WHERE id=?`, tokens[0].ID).Scan(&usedAt); err != nil {
		t.Fatalf("query join token: %v", err)
	}
	if !usedAt.Valid {
		t.Fatal("successful bootstrap did not consume its join token")
	}
}
