package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/server/store"
)

// newClusterTestStore builds an in-memory store that also carries the
// srv_cluster_join_tokens table (newTestStore only creates the tokens table).
func newClusterTestStore(t *testing.T) *ClusterService {
	t.Helper()
	st := newTestStore(t)
	_, err := st.ServerDB.Exec(`CREATE TABLE IF NOT EXISTS srv_cluster_join_tokens (
		id            TEXT PRIMARY KEY,
		token_hash    TEXT NOT NULL UNIQUE,
		hostname      TEXT NOT NULL DEFAULT '',
		label         TEXT,
		created_by    TEXT,
		created_on    TEXT NOT NULL DEFAULT '',
		created_at    DATETIME NOT NULL,
		expires_at    DATETIME NOT NULL,
		used_at       DATETIME,
		used_by       TEXT,
		lockout_until DATETIME
	)`)
	if err != nil {
		t.Fatalf("failed to create cluster table: %v", err)
	}
	for _, schema := range []string{
		`CREATE TABLE IF NOT EXISTS srv_cluster_state (key TEXT NOT NULL,node_id TEXT NOT NULL DEFAULT '',value TEXT NOT NULL,updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,PRIMARY KEY(key,node_id))`,
		`CREATE TABLE IF NOT EXISTS app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1, updated_at TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS learned_origins (host TEXT PRIMARY KEY, observed_at INTEGER NOT NULL)`,
	} {
		if _, err := st.ServerDB.Exec(schema); err != nil {
			t.Fatalf("failed to create cluster support table: %v", err)
		}
	}
	return NewClusterService(st)
}

func TestClusterAPIKeyStorageAndAutomatedIdentity(t *testing.T) {
	svc := newClusterTestStore(t)
	key := strings.Repeat("k", 64)
	t.Setenv("CLUSTER_API_KEY", key)
	if _, err := svc.store.ServerDB.Exec(`CREATE TABLE IF NOT EXISTS srv_cluster_state (key TEXT NOT NULL,node_id TEXT NOT NULL DEFAULT '',value TEXT NOT NULL,updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,PRIMARY KEY(key,node_id))`); err != nil {
		t.Fatalf("create cluster state: %v", err)
	}
	created, err := svc.InitializeClusterAPIKey(context.Background(), key)
	if err != nil || !created {
		t.Fatalf("initialize cluster key = %t, err=%v", created, err)
	}
	created, err = svc.InitializeClusterAPIKey(context.Background(), strings.Repeat("z", 64))
	if err != nil || created {
		t.Fatalf("second cluster key initialization = %t, err=%v", created, err)
	}
	configured, err := svc.ClusterAPIKeyConfigured(context.Background())
	if err != nil || !configured {
		t.Fatalf("cluster key configured = %t, err=%v", configured, err)
	}
	if !svc.ValidateClusterAPIKey(context.Background(), key) || svc.ValidateClusterAPIKey(context.Background(), strings.Repeat("x", 64)) {
		t.Fatal("cluster key validation returned an unexpected result")
	}
	var stored string
	if err := svc.store.ServerDB.QueryRow(`SELECT value FROM srv_cluster_state WHERE key=?`, clusterAPIKeyStateName).Scan(&stored); err != nil {
		t.Fatalf("read key hash: %v", err)
	}
	if stored == key || len(stored) != 64 {
		t.Fatal("cluster API key was stored without hashing")
	}
	if err := svc.SetClusterAPIKey(context.Background(), "short"); !errors.Is(err, ErrInvalidClusterAPIKey) {
		t.Fatalf("invalid key error = %v", err)
	}
	identity := NodeIdentity{ID: "node-a", DisplayName: "Node A", PublicURL: "https://node-a.example.test"}
	svc.SetLocalIdentity(identity)
	if _, err := svc.store.ServerDB.Exec(`CREATE TABLE IF NOT EXISTS srv_cluster_state (key TEXT NOT NULL,node_id TEXT NOT NULL DEFAULT '',value TEXT NOT NULL,updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,PRIMARY KEY(key,node_id))`); err != nil {
		t.Fatalf("create cluster metadata: %v", err)
	}
	standalone, err := svc.AutomatedIdentity(context.Background(), "/api/v1", "admin")
	if err != nil || standalone.Role != "standalone" || standalone.ClusterID != nil || standalone.InstanceID == "" {
		t.Fatalf("standalone identity = %+v, err=%v", standalone, err)
	}
	if _, err := svc.store.ServerDB.Exec(`CREATE TABLE srv_nodes (id TEXT PRIMARY KEY,status TEXT NOT NULL,public_url TEXT NOT NULL DEFAULT '')`); err != nil {
		t.Fatalf("create cluster node table: %v", err)
	}
	if _, err := svc.store.ServerDB.Exec(`INSERT INTO srv_nodes(id,status,public_url) VALUES('node-a','healthy','https://node-a.example.test')`); err != nil {
		t.Fatalf("insert primary node: %v", err)
	}
	if _, err := svc.store.ServerDB.Exec(`INSERT INTO srv_cluster_state(key,node_id,value) VALUES('cluster.id','','cluster-a'),('cluster.primary','','{"node_id":"node-a","epoch":1}')`); err != nil {
		t.Fatalf("insert cluster identity: %v", err)
	}
	primary, err := svc.AutomatedIdentity(context.Background(), "/api/v1", "admin")
	if err != nil || primary.Role != "primary" || primary.PrimaryURL != identity.PublicURL || primary.JoinURL != "https://node-a.example.test/api/v1/server/admin/nodes/join" || primary.ClusterID == nil || *primary.ClusterID != "cluster-a" {
		t.Fatalf("primary identity = %+v, err=%v", primary, err)
	}
	if primary.InstanceID != standalone.InstanceID {
		t.Fatal("instance ID changed during the process")
	}
	if err := svc.RemoveClusterAPIKey(context.Background()); err != nil {
		t.Fatalf("remove cluster key: %v", err)
	}
	if svc.ValidateClusterAPIKey(context.Background(), key) {
		t.Fatal("removed cluster API key remained valid")
	}
}

func TestAutomatedIdentityAuthenticatesUninitializedSelfWithConfiguredKey(t *testing.T) {
	svc := newClusterTestStore(t)
	key := strings.Repeat("k", 64)
	t.Setenv("CLUSTER_API_KEY", key)
	t.Setenv("CLUSTER_API_SERVER", "https://primary.example.test")
	svc.SetLocalIdentity(NodeIdentity{ID: "node-a", DisplayName: "Node A", PublicURL: "https://node-a.example.test"})
	if svc.ValidateClusterAPIKey(context.Background(), key) || !svc.ValidateConfiguredClusterAPIKeyForIdentity(context.Background(), key) || svc.ValidateConfiguredClusterAPIKeyForIdentity(context.Background(), strings.Repeat("x", 64)) {
		t.Fatal("uninitialized identity authentication did not stay limited to the configured key")
	}
	identity, err := svc.AutomatedIdentity(context.Background(), "/api/v1", "admin")
	if err != nil || identity.Role != "standalone" || identity.ClusterID != nil || identity.InstanceID == "" {
		t.Fatalf("self identity = %+v, err=%v", identity, err)
	}
	if _, err := svc.InitializeClusterState(context.Background(), "Caslink", key); err != nil {
		t.Fatalf("initialize cluster state: %v", err)
	}
	if svc.ValidateConfiguredClusterAPIKeyForIdentity(context.Background(), key) {
		t.Fatal("identity-only environment key remained valid after cluster initialization")
	}
	if err := svc.RemoveClusterAPIKey(context.Background()); err != nil {
		t.Fatalf("remove initialized cluster key: %v", err)
	}
	if svc.ValidateClusterAPIKey(context.Background(), key) || svc.ValidateConfiguredClusterAPIKeyForIdentity(context.Background(), key) {
		t.Fatal("removed environment key remained valid after the stored key was revoked")
	}
}

func createJoinNodeIdentityTable(t *testing.T, svc *ClusterService) {
	t.Helper()
	if _, err := svc.store.ServerDB.Exec(`CREATE TABLE IF NOT EXISTS srv_nodes (id TEXT PRIMARY KEY, hostname TEXT NOT NULL)`); err != nil {
		t.Fatalf("create node identity table: %v", err)
	}
}

func TestClusterSystemInfoContainsNodeDetailTelemetry(t *testing.T) {
	svc := newClusterTestStore(t)
	svc.SetDataDir(t.TempDir())
	svc.SetTorStatusProvider(func() ClusterTorStatus {
		return ClusterTorStatus{Enabled: true, Running: true, Status: "healthy", OnionAddress: "example.onion"}
	})

	var telemetry map[string]any
	if err := json.Unmarshal([]byte(svc.clusterSystemInfo(context.Background())), &telemetry); err != nil {
		t.Fatalf("decode telemetry: %v", err)
	}
	for _, field := range []string{"cpu_usage_percent", "memory_total_bytes", "memory_used_bytes", "disk_total_bytes", "disk_free_bytes", "disk_used_bytes", "database_status", "database_latency_ms", "tor"} {
		if _, ok := telemetry[field]; !ok {
			t.Errorf("telemetry missing %q: %#v", field, telemetry)
		}
	}
	if telemetry["database_status"] != "connected" {
		t.Errorf("database_status = %v, want connected", telemetry["database_status"])
	}
	tor, ok := telemetry["tor"].(map[string]any)
	if !ok || tor["onion_address"] != "example.onion" || tor["running"] != true {
		t.Errorf("Tor telemetry = %#v, want running example.onion", telemetry["tor"])
	}
}

func TestHeartbeatVersionsReportSharedAndLocalVersions(t *testing.T) {
	svc := newClusterTestStore(t)
	for name, version := range map[string]int{"installation_secret": 4, "cookie_signing_key": 3, "csrf_token_secret": 2} {
		if _, err := svc.store.ServerDB.Exec(`INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,?,?)`, name, "value", version, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := svc.store.ServerDB.Exec(`INSERT INTO learned_origins(host,observed_at) VALUES(?,?)`, "example.test", 123); err != nil {
		t.Fatal(err)
	}
	configDir := t.TempDir()
	encryptionKey, err := appcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	secrets := []byte("security:\n  encryption_key: " + encryptionKey + "\n  encryption_key_version: 7\n")
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), secrets, 0600); err != nil {
		t.Fatal(err)
	}
	svc.SetConfigDir(configDir)
	svc.SetLoadedSecretVersions(map[string]int64{"installation_secret": 3, "encryption_key": 6})
	installation, encryption, cookie, csrf, origins, err := svc.heartbeatVersions(context.Background())
	if err != nil {
		t.Fatalf("heartbeatVersions() error = %v", err)
	}
	if installation != 3 || encryption != 6 || cookie != 3 || csrf != 2 || origins != "123" {
		t.Fatalf("heartbeatVersions() = (%d,%d,%d,%d,%q), want loaded versions (3,6,3,2,%q)", installation, encryption, cookie, csrf, origins, "123")
	}
}

func TestPrimaryNodeIDUsesRecordedPrimaryAndHealthyFallback(t *testing.T) {
	svc := newClusterTestStore(t)
	_, err := svc.store.ServerDB.Exec(`CREATE TABLE srv_nodes (
		id TEXT PRIMARY KEY, status TEXT NOT NULL, last_heartbeat DATETIME NOT NULL
	)`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.store.ServerDB.Exec(`CREATE TABLE IF NOT EXISTS srv_cluster_state (
		key TEXT NOT NULL, node_id TEXT NOT NULL DEFAULT '', value TEXT NOT NULL, updated_at DATETIME NOT NULL, PRIMARY KEY(key,node_id)
	)`)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct{ id, status string }{{"node-z", "healthy"}, {"node-b", "degraded"}, {"node-a", "healthy"}} {
		if _, err := svc.store.ServerDB.Exec(`INSERT INTO srv_nodes (id,status,last_heartbeat) VALUES(?,?,?)`, row.id, row.status, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
	primaryValue, err := encodeClusterPrimary(clusterPrimaryRecord{NodeID: "node-a", Epoch: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.store.ServerDB.Exec(`INSERT INTO srv_cluster_state(key,node_id,value) VALUES(?,?,?)`, clusterPrimaryStateKey, "", primaryValue); err != nil {
		t.Fatal(err)
	}
	got, err := svc.primaryNodeID(context.Background())
	if err != nil {
		t.Fatalf("primaryNodeID() error = %v", err)
	}
	if got != "node-a" {
		t.Fatalf("primaryNodeID() = %q, want recorded primary node-a", got)
	}
	if _, err := svc.store.ServerDB.Exec(`UPDATE srv_nodes SET status='offline' WHERE id='node-a'`); err != nil {
		t.Fatal(err)
	}
	got, err = svc.primaryNodeID(context.Background())
	if err != nil || got != "node-z" {
		t.Fatalf("primaryNodeID() after primary failure = %q, err=%v; want lowest healthy node-z", got, err)
	}
	if _, err := svc.store.ServerDB.Exec(`UPDATE srv_nodes SET status='healthy' WHERE id='node-a'`); err != nil {
		t.Fatal(err)
	}
	got, err = svc.primaryNodeID(context.Background())
	if err != nil || got != "node-a" {
		t.Fatalf("primaryNodeID() after former primary returns = %q, err=%v; want recorded primary node-a", got, err)
	}
}

func TestIsPrimaryTransitionsByCASAndReturningPrimaryDoesNotPreempt(t *testing.T) {
	svc := newClusterTestStore(t)
	base := svc.store
	cache := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	defer func() { _ = cache.Close() }()
	svc.store = store.NewTestClusterStoreFromStore(base, "postgres", "redis", cache)
	db := svc.store.ServerDB
	if _, err := db.Exec(`CREATE TABLE srv_nodes (id TEXT PRIMARY KEY,status TEXT NOT NULL,last_heartbeat DATETIME NOT NULL,installation_secret_version INTEGER NOT NULL DEFAULT 0,cookie_signing_key_version INTEGER NOT NULL DEFAULT 0,csrf_token_secret_version INTEGER NOT NULL DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, node := range []struct {
		id  string
		age time.Duration
	}{{"node-a", 6 * time.Minute}, {"node-b", 10 * time.Second}, {"node-c", 10 * time.Second}} {
		if _, err := db.Exec(`INSERT INTO srv_nodes(id,status,last_heartbeat) VALUES(?,'healthy',?)`, node.id, now.Add(-node.age)); err != nil {
			t.Fatal(err)
		}
	}
	initial, err := encodeClusterPrimary(clusterPrimaryRecord{NodeID: "node-a", Epoch: 4})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO srv_cluster_state(key,node_id,value) VALUES(?,?,?)`, clusterPrimaryStateKey, "", initial); err != nil {
		t.Fatal(err)
	}
	primary, err := svc.IsPrimary(context.Background(), "node-b")
	if err != nil || !primary {
		t.Fatalf("IsPrimary(node-b) = %t, err=%v; want elected primary", primary, err)
	}
	primary, err = svc.IsPrimary(context.Background(), "node-c")
	if err != nil || primary {
		t.Fatalf("IsPrimary(node-c) = %t, err=%v; want secondary", primary, err)
	}
	var value string
	if err := db.QueryRow(`SELECT value FROM srv_cluster_state WHERE key=? AND node_id=''`, clusterPrimaryStateKey).Scan(&value); err != nil {
		t.Fatal(err)
	}
	want := clusterPrimaryRecord{NodeID: "node-b", Epoch: 5}
	if record, err := parseClusterPrimary(value); err != nil || record != want {
		t.Fatalf("elected primary = %+v, err=%v; want %+v", record, err, want)
	}
	if _, err := db.Exec(`UPDATE srv_nodes SET last_heartbeat=?,status='healthy' WHERE id='node-a'`, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	primary, err = svc.IsPrimary(context.Background(), "node-a")
	if err != nil || primary {
		t.Fatalf("returning former primary = %t, err=%v; want secondary", primary, err)
	}
	if err := db.QueryRow(`SELECT value FROM srv_cluster_state WHERE key=? AND node_id=''`, clusterPrimaryStateKey).Scan(&value); err != nil {
		t.Fatal(err)
	}
	if record, err := parseClusterPrimary(value); err != nil || record != want {
		t.Fatalf("returning former primary preempted election: %+v, err=%v; want %+v", record, err, want)
	}
}

func TestInitializeClusterStateStoresIDNameAPIKeyHashAndPrimaryTogether(t *testing.T) {
	svc := newClusterTestStore(t)
	svc.SetLocalIdentity(NodeIdentity{ID: "node-init"})
	key := strings.Repeat("k", 64)
	id, err := svc.InitializeClusterState(context.Background(), "Caslink", key)
	if err != nil {
		t.Fatalf("InitializeClusterState() error = %v", err)
	}
	if len(id) != len("cluster_")+12 || !strings.HasPrefix(id, "cluster_") {
		t.Fatalf("cluster ID = %q; want cluster_ plus 12 lowercase hex characters", id)
	}
	var name, keyHash, primaryValue string
	for _, item := range []struct {
		key string
		out *string
	}{{"cluster.name", &name}, {clusterAPIKeyStateName, &keyHash}, {clusterPrimaryStateKey, &primaryValue}} {
		if err := svc.store.ServerDB.QueryRow(`SELECT value FROM srv_cluster_state WHERE key=? AND node_id=''`, item.key).Scan(item.out); err != nil {
			t.Fatalf("read initialized %s: %v", item.key, err)
		}
	}
	if name != "Caslink cluster" {
		t.Fatalf("cluster name = %q, want Caslink cluster", name)
	}
	if len(keyHash) != 64 || keyHash == key {
		t.Fatal("cluster API key was not stored as a SHA-256 hash")
	}
	primary, err := parseClusterPrimary(primaryValue)
	if err != nil || primary != (clusterPrimaryRecord{NodeID: "node-init", Epoch: 1}) {
		t.Fatalf("cluster primary = %+v, err=%v", primary, err)
	}
	svc.SetLocalIdentity(NodeIdentity{ID: "node-later"})
	secondID, err := svc.InitializeClusterState(context.Background(), "Other Name", strings.Repeat("z", 64))
	if err != nil || secondID != id {
		t.Fatalf("second InitializeClusterState() = %q, %v; want original ID %q", secondID, err, id)
	}
	var currentPrimary string
	if err := svc.store.ServerDB.QueryRow(`SELECT value FROM srv_cluster_state WHERE key=? AND node_id=''`, clusterPrimaryStateKey).Scan(&currentPrimary); err != nil || currentPrimary != primaryValue {
		t.Fatalf("second initializer changed primary to %q, err=%v", currentPrimary, err)
	}
}

func TestGenerateJoinTokenFormat(t *testing.T) {
	svc := newClusterTestStore(t)
	plaintext, err := svc.GenerateJoinToken(context.Background(), "node-2.example.com", "eu-west", "primary")
	if err != nil {
		t.Fatalf("GenerateJoinToken failed: %v", err)
	}
	if !strings.HasPrefix(plaintext, "node_") {
		t.Errorf("token %q missing node_ prefix", plaintext)
	}
	// node_ (5) + 32 random chars.
	if len(plaintext) != len("node_")+32 {
		t.Errorf("token %q has unexpected length %d", plaintext, len(plaintext))
	}
}

func TestGenerateAndConsumeJoinToken(t *testing.T) {
	svc := newClusterTestStore(t)
	createJoinNodeIdentityTable(t, svc)
	ctx := context.Background()

	plaintext, err := svc.GenerateJoinToken(ctx, "node-2.example.com", "node-2", "primary")
	if err != nil {
		t.Fatalf("GenerateJoinToken failed: %v", err)
	}
	if err := svc.ValidateAndConsume(ctx, plaintext, "wrong.example.com"); err == nil {
		t.Fatal("token accepted for a hostname other than its bound hostname")
	}
	var usedAt sql.NullTime
	if err := svc.store.ServerDB.QueryRow(`SELECT used_at FROM srv_cluster_join_tokens WHERE token_hash=?`, hashAPIToken(plaintext)).Scan(&usedAt); err != nil {
		t.Fatalf("read token after hostname mismatch: %v", err)
	}
	if usedAt.Valid {
		t.Fatal("hostname mismatch consumed the token")
	}

	if err := svc.ValidateAndConsume(ctx, plaintext, "NODE-2.EXAMPLE.COM"); err != nil {
		t.Fatalf("first ValidateAndConsume should succeed: %v", err)
	}

	// Second redemption must be rejected — the token is single-use and now in
	// its reuse-lockout window.
	if err := svc.ValidateAndConsume(ctx, plaintext, "node-2.example.com"); err == nil {
		t.Fatal("second ValidateAndConsume should fail (single-use)")
	}
}

func TestValidateJoinHostname(t *testing.T) {
	for _, test := range []struct {
		input string
		want  string
		valid bool
	}{
		{input: "NODE-2.Example.COM", want: "node-2.example.com", valid: true},
		{input: "a", want: "a", valid: true},
		{input: "-bad.example", valid: false},
		{input: "bad-.example", valid: false},
		{input: "bad_name.example", valid: false},
		{input: "host:443", valid: false},
		{input: "https://host.example", valid: false},
		{input: "a..example", valid: false},
	} {
		got, err := ValidateJoinHostname(test.input)
		if test.valid && (err != nil || got != test.want) {
			t.Errorf("ValidateJoinHostname(%q) = %q, %v; want %q", test.input, got, err, test.want)
		}
		if !test.valid && err == nil {
			t.Errorf("ValidateJoinHostname(%q) accepted invalid hostname", test.input)
		}
	}
}

func TestExpiredJoinTokenRejected(t *testing.T) {
	svc := newClusterTestStore(t)
	createJoinNodeIdentityTable(t, svc)
	ctx := context.Background()

	plaintext, err := svc.GenerateJoinToken(ctx, "node-2.example.com", "", "primary")
	if err != nil {
		t.Fatalf("GenerateJoinToken failed: %v", err)
	}
	// Force the single token past its expiry.
	if _, err := svc.store.ServerDB.Exec(
		`UPDATE srv_cluster_join_tokens SET expires_at = ?`,
		time.Now().Add(-1*time.Minute).UTC(),
	); err != nil {
		t.Fatalf("failed to age token: %v", err)
	}

	err = svc.ValidateAndConsume(ctx, plaintext, "node-2.example.com")
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected expired error, got %v", err)
	}
}

func TestInvalidJoinTokenRejected(t *testing.T) {
	svc := newClusterTestStore(t)
	createJoinNodeIdentityTable(t, svc)
	err := svc.ValidateAndConsume(context.Background(), "node_notarealtokenatall000000000000", "node-2.example.com")
	if err == nil || !strings.Contains(err.Error(), "invalid") {
		t.Fatalf("expected invalid error, got %v", err)
	}
}

func TestListAndRevokeJoinTokens(t *testing.T) {
	svc := newClusterTestStore(t)
	ctx := context.Background()

	if _, err := svc.GenerateJoinToken(ctx, "node-a.example.com", "a", "primary"); err != nil {
		t.Fatalf("generate a failed: %v", err)
	}
	if _, err := svc.GenerateJoinToken(ctx, "node-b.example.com", "b", "primary"); err != nil {
		t.Fatalf("generate b failed: %v", err)
	}

	list, err := svc.ListJoinTokens(ctx, 50)
	if err != nil {
		t.Fatalf("ListJoinTokens failed: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("expected 2 tokens, got %d", len(list))
	}
	for _, rec := range list {
		if rec.Status() != "pending" {
			t.Errorf("fresh token should be pending, got %q", rec.Status())
		}
	}

	// Revoke a pending token, then confirm it is gone and can't be redeemed.
	id := list[0].ID
	if err := svc.RevokeJoinToken(ctx, id); err != nil {
		t.Fatalf("RevokeJoinToken failed: %v", err)
	}
	after, _ := svc.ListJoinTokens(ctx, 50)
	if len(after) != 1 {
		t.Fatalf("expected 1 token after revoke, got %d", len(after))
	}
	// Revoking again is a no-op error (already removed).
	if err := svc.RevokeJoinToken(ctx, id); err == nil {
		t.Fatal("revoking a missing token should error")
	}
}

func TestRevokeUsedJoinTokenFails(t *testing.T) {
	svc := newClusterTestStore(t)
	createJoinNodeIdentityTable(t, svc)
	ctx := context.Background()

	plaintext, err := svc.GenerateJoinToken(ctx, "node-2.example.com", "", "primary")
	if err != nil {
		t.Fatalf("GenerateJoinToken failed: %v", err)
	}
	if err := svc.ValidateAndConsume(ctx, plaintext, "node-2.example.com"); err != nil {
		t.Fatalf("consume failed: %v", err)
	}
	list, _ := svc.ListJoinTokens(ctx, 50)
	if len(list) != 1 || list[0].Status() != "used" {
		t.Fatalf("expected 1 used token, got %+v", list)
	}
	// A used token must be retained (its lockout keeps defeating replay), so
	// revocation must refuse to delete it.
	if err := svc.RevokeJoinToken(ctx, list[0].ID); err == nil {
		t.Fatal("revoking a used token should error")
	}
}

func TestValidateAndConsumeRejectsDuplicateHostnameWithoutConsumingToken(t *testing.T) {
	for _, test := range []struct {
		name, hostname string
	}{
		{name: "hostname", hostname: "existing-host"},
	} {
		t.Run(test.name, func(t *testing.T) {
			svc := newClusterTestStore(t)
			ctx := context.Background()
			if _, err := svc.store.ServerDB.Exec(`CREATE TABLE srv_nodes (
				id TEXT PRIMARY KEY, hostname TEXT NOT NULL, ip_address TEXT NOT NULL DEFAULT '',
				version TEXT NOT NULL DEFAULT '', commit_hash TEXT NOT NULL DEFAULT '',
				status TEXT NOT NULL DEFAULT 'healthy',
				joined_at DATETIME NOT NULL, last_heartbeat DATETIME NOT NULL,
				system_info TEXT NOT NULL DEFAULT '{}')`); err != nil {
				t.Fatal(err)
			}
			if _, err := svc.store.ServerDB.Exec(`INSERT INTO srv_nodes (id,hostname,ip_address,version,commit_hash,status,joined_at,last_heartbeat,system_info) VALUES(?,?,?,?,?,'healthy',?,?,'{}')`, "existing-node", "existing-host", "", "v1", "abc", time.Now(), time.Now()); err != nil {
				t.Fatal(err)
			}
			token, err := svc.GenerateJoinToken(ctx, test.hostname, "duplicate test", "admin")
			if err != nil {
				t.Fatal(err)
			}
			err = svc.ValidateAndConsume(ctx, token, test.hostname)
			if err == nil || !strings.Contains(err.Error(), "hostname already registered") {
				t.Fatalf("ValidateAndConsume() error = %v, want duplicate hostname", err)
			}
			records, err := svc.ListJoinTokens(ctx, 10)
			if err != nil {
				t.Fatal(err)
			}
			if len(records) != 1 || records[0].Status() != "pending" {
				t.Fatalf("duplicate identity consumed join token: records=%+v", records)
			}
		})
	}
}

func TestReadNodeAppSecretVersionsUsesCurrentValuesWithoutHeartbeat(t *testing.T) {
	svc := newClusterTestStore(t)
	db := svc.store.ServerDB
	if _, err := db.Exec(`CREATE TABLE srv_nodes (id TEXT PRIMARY KEY,installation_secret_version INTEGER NOT NULL DEFAULT 0,cookie_signing_key_version INTEGER NOT NULL DEFAULT 0,csrf_token_secret_version INTEGER NOT NULL DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO srv_nodes(id) VALUES('node-no-heartbeat')`); err != nil {
		t.Fatal(err)
	}
	for name, version := range map[string]int64{"installation_secret": 5, "cookie_signing_key": 7, "csrf_token_secret": 9} {
		if _, err := db.Exec(`INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,?,?)`, name, "encoded", version, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
	}
	var got []nodeAppSecretVersion
	if err := svc.store.WriteServer(context.Background(), func(tx *sql.Tx) error {
		var err error
		got, err = readNodeAppSecretVersions(context.Background(), tx, "node-no-heartbeat")
		return err
	}); err != nil {
		t.Fatalf("read secret versions for node without heartbeat: %v", err)
	}
	want := []nodeAppSecretVersion{
		{name: "installation_secret", version: 5},
		{name: "cookie_signing_key", version: 7},
		{name: "csrf_token_secret", version: 9},
	}
	if len(got) != len(want) {
		t.Fatalf("secret versions = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("secret version[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestRemoveSelfDeletesOnlyCurrentNodeAndRecordsSecretVersions(t *testing.T) {
	svc := newClusterTestStore(t)
	db := svc.store.ServerDB
	for _, schema := range []string{
		`CREATE TABLE srv_nodes (
			id TEXT PRIMARY KEY, hostname TEXT NOT NULL, ip_address TEXT NOT NULL DEFAULT '',
			version TEXT NOT NULL DEFAULT '', commit_hash TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'healthy',
			joined_at DATETIME NOT NULL, last_heartbeat DATETIME NOT NULL,
			system_info TEXT NOT NULL DEFAULT '{}', installation_secret_version INTEGER NOT NULL DEFAULT 0,
			cookie_signing_key_version INTEGER NOT NULL DEFAULT 0, csrf_token_secret_version INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE IF NOT EXISTS app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1, updated_at TEXT NOT NULL)`,
		`CREATE TABLE app_secret_revocations (name TEXT NOT NULL, version INTEGER NOT NULL, node_id TEXT NOT NULL, revoked_at TEXT NOT NULL, PRIMARY KEY(name,version,node_id))`,
		`CREATE TABLE srv_replica_acks (node_id TEXT NOT NULL, replica TEXT NOT NULL, acked_seq INTEGER, updated_at TEXT NOT NULL, PRIMARY KEY(node_id,replica))`,
		`CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT,timestamp INTEGER NOT NULL DEFAULT 0,level TEXT NOT NULL DEFAULT 'info',category TEXT NOT NULL,action TEXT NOT NULL,actor_type TEXT,actor_id TEXT,actor_ip TEXT,target_type TEXT,target_id TEXT,details TEXT,success INTEGER NOT NULL DEFAULT 1)`,
	} {
		if _, err := db.Exec(schema); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	for _, node := range []struct {
		id                   string
		installation, cookie int
	}{{"node-a", 2, 1}, {"node-b", 3, 2}} {
		if _, err := db.Exec(`INSERT INTO srv_nodes (id,hostname,version,commit_hash,status,joined_at,last_heartbeat,system_info,installation_secret_version,cookie_signing_key_version) VALUES(?,?,?,'abc','healthy',?,?,'{}',?,?)`, node.id, node.id+".internal", "v1", now, now, node.installation, node.cookie); err != nil {
			t.Fatal(err)
		}
	}
	for name, version := range map[string]int{"installation_secret": 3, "cookie_signing_key": 2} {
		if _, err := db.Exec(`INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,?,?)`, name, "encoded", version, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO srv_replica_acks(node_id,replica,acked_seq,updated_at) VALUES('node-a','mysql-east',4,'now')`); err != nil {
		t.Fatal(err)
	}
	if err := svc.RemoveSelf(context.Background(), "node-a"); err != nil {
		t.Fatalf("RemoveSelf() error = %v", err)
	}
	var ownNodes, remainingNodes, revocations, acknowledgements int
	if err := db.QueryRow(`SELECT COUNT(*) FROM srv_nodes WHERE id='node-a'`).Scan(&ownNodes); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM srv_nodes WHERE id='node-b'`).Scan(&remainingNodes); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM app_secret_revocations WHERE node_id='node-a'`).Scan(&revocations); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM srv_replica_acks WHERE node_id='node-a'`).Scan(&acknowledgements); err != nil {
		t.Fatal(err)
	}
	if ownNodes != 0 || remainingNodes != 1 || revocations != 4 || acknowledgements != 0 {
		t.Fatalf("RemoveSelf() results: own=%d remaining=%d revocations=%d acknowledgements=%d; want 0, 1, 4, 0", ownNodes, remainingNodes, revocations, acknowledgements)
	}
	var removalEvents int
	if err := db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='cluster.node_removed'`).Scan(&removalEvents); err != nil || removalEvents != 1 {
		t.Fatalf("self-removal audit event count = %d, err=%v; want 1", removalEvents, err)
	}
	for _, expected := range []struct {
		name    string
		version int
	}{
		{name: "installation_secret", version: 2},
		{name: "installation_secret", version: 3},
		{name: "cookie_signing_key", version: 1},
		{name: "cookie_signing_key", version: 2},
	} {
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM app_secret_revocations WHERE node_id='node-a' AND name=? AND version=?`, expected.name, expected.version).Scan(&count); err != nil || count != 1 {
			t.Fatalf("RemoveSelf() revocation %s version %d count=%d, err=%v; want 1", expected.name, expected.version, count, err)
		}
	}
}

func TestRemoveSelfHandsPrimaryToLowestHealthyPeerBeforeDeletingNode(t *testing.T) {
	svc := newClusterTestStore(t)
	db := svc.store.ServerDB
	for _, schema := range []string{
		`CREATE TABLE srv_nodes (id TEXT PRIMARY KEY,status TEXT NOT NULL,last_heartbeat DATETIME NOT NULL,installation_secret_version INTEGER NOT NULL DEFAULT 0,cookie_signing_key_version INTEGER NOT NULL DEFAULT 0,csrf_token_secret_version INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE app_secret_revocations (name TEXT NOT NULL,version INTEGER NOT NULL,node_id TEXT NOT NULL,revoked_at TEXT NOT NULL,PRIMARY KEY(name,version,node_id))`,
		`CREATE TABLE srv_replica_acks (node_id TEXT NOT NULL,replica TEXT NOT NULL,acked_seq INTEGER,updated_at TEXT NOT NULL,PRIMARY KEY(node_id,replica))`,
		`CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT,timestamp INTEGER NOT NULL DEFAULT 0,level TEXT NOT NULL DEFAULT 'info',category TEXT NOT NULL,action TEXT NOT NULL,actor_type TEXT,actor_id TEXT,actor_ip TEXT,target_type TEXT,target_id TEXT,details TEXT,success INTEGER NOT NULL DEFAULT 1)`,
	} {
		if _, err := db.Exec(schema); err != nil {
			t.Fatal(err)
		}
	}
	for _, node := range []struct{ id, status string }{{"node-self", "healthy"}, {"node-z", "healthy"}, {"node-a", "healthy"}} {
		if _, err := db.Exec(`INSERT INTO srv_nodes(id,status,last_heartbeat) VALUES(?,?,?)`, node.id, node.status, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
	primaryValue, err := encodeClusterPrimary(clusterPrimaryRecord{NodeID: "node-self", Epoch: 8})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO srv_cluster_state(key,node_id,value) VALUES(?,?,?)`, clusterPrimaryStateKey, "", primaryValue); err != nil {
		t.Fatal(err)
	}
	if err := svc.RemoveSelf(context.Background(), "node-self"); err != nil {
		t.Fatalf("RemoveSelf() error = %v", err)
	}
	var value string
	if err := db.QueryRow(`SELECT value FROM srv_cluster_state WHERE key=? AND node_id=''`, clusterPrimaryStateKey).Scan(&value); err != nil {
		t.Fatal(err)
	}
	primary, err := parseClusterPrimary(value)
	if err != nil || primary != (clusterPrimaryRecord{NodeID: "node-a", Epoch: 9}) {
		t.Fatalf("handed-over primary = %+v, err=%v; want node-a at epoch 9", primary, err)
	}
	var selfCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM srv_nodes WHERE id='node-self'`).Scan(&selfCount); err != nil || selfCount != 0 {
		t.Fatalf("self node count after removal = %d, err=%v; want zero", selfCount, err)
	}
}

func TestPruneStaleNodesRemovesOnlyStaleNonPrimaryAndAudits(t *testing.T) {
	svc := newClusterTestStore(t)
	base := svc.store
	cache := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	defer func() { _ = cache.Close() }()
	svc.store = store.NewTestClusterStoreFromStore(base, "postgres", "redis", cache)
	db := svc.store.ServerDB
	for _, schema := range []string{
		`CREATE TABLE srv_nodes (id TEXT PRIMARY KEY, hostname TEXT NOT NULL, ip_address TEXT NOT NULL DEFAULT '', version TEXT NOT NULL DEFAULT '', commit_hash TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'healthy', joined_at DATETIME NOT NULL, last_heartbeat DATETIME NOT NULL, system_info TEXT NOT NULL DEFAULT '{}', installation_secret_version INTEGER NOT NULL DEFAULT 0, cookie_signing_key_version INTEGER NOT NULL DEFAULT 0, csrf_token_secret_version INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE IF NOT EXISTS srv_cluster_state (key TEXT NOT NULL,node_id TEXT NOT NULL DEFAULT '',value TEXT NOT NULL,updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,PRIMARY KEY(key,node_id))`,
		`CREATE TABLE app_secret_revocations (name TEXT NOT NULL, version INTEGER NOT NULL, node_id TEXT NOT NULL, revoked_at TEXT NOT NULL, PRIMARY KEY(name,version,node_id))`,
		`CREATE TABLE srv_replica_acks (node_id TEXT NOT NULL, replica TEXT NOT NULL, acked_seq INTEGER, updated_at TEXT NOT NULL, PRIMARY KEY(node_id,replica))`,
		`CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT,timestamp INTEGER NOT NULL DEFAULT 0,level TEXT NOT NULL DEFAULT 'info',category TEXT NOT NULL,action TEXT NOT NULL,actor_type TEXT,actor_id TEXT,actor_ip TEXT,target_type TEXT,target_id TEXT,details TEXT,success INTEGER NOT NULL DEFAULT 1)`,
	} {
		if _, err := db.Exec(schema); err != nil {
			t.Fatalf("create pruning schema: %v", err)
		}
	}
	now := time.Now().UTC()
	for _, node := range []struct {
		id                 string
		age                time.Duration
		installation, csrf int
		cookie             int
	}{{"node-primary", 30 * time.Second, 3, 2, 2}, {"node-fresh", 30 * time.Second, 3, 2, 2}, {"node-stale", 2 * time.Hour, 2, 0, 1}} {
		if _, err := db.Exec(`INSERT INTO srv_nodes (id,hostname,status,joined_at,last_heartbeat,installation_secret_version,cookie_signing_key_version,csrf_token_secret_version) VALUES(?,?,'healthy',?,?,?,?,?)`, node.id, node.id, now, now.Add(-node.age), node.installation, node.cookie, node.csrf); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO srv_cluster_state(key,node_id,value) VALUES('cluster.primary','','{"node_id":"node-primary","epoch":1}')`); err != nil {
		t.Fatal(err)
	}
	for name, version := range map[string]int{"installation_secret": 3, "cookie_signing_key": 2} {
		if _, err := db.Exec(`INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,?,?)`, name, "encoded", version, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO srv_replica_acks(node_id,replica,acked_seq,updated_at) VALUES('node-stale','mysql-east',4,'now')`); err != nil {
		t.Fatal(err)
	}
	svc.SetLocalIdentity(NodeIdentity{ID: "node-primary"})
	primary, err := svc.IsPrimary(context.Background(), "node-primary")
	if err != nil || !primary {
		var state, status string
		_ = db.QueryRow(`SELECT value FROM srv_cluster_state WHERE key=? AND node_id=''`, clusterPrimaryStateKey).Scan(&state)
		_ = db.QueryRow(`SELECT status FROM srv_nodes WHERE id='node-primary'`).Scan(&status)
		record, parseErr := parseClusterPrimary(state)
		t.Fatalf("IsPrimary(node-primary) = %t, err=%v, state=%q, record=%#v, equal=%t, status=%q, identity=%#v, parseErr=%v", primary, err, state, record, record.NodeID == "node-primary", status, svc.LocalIdentity(), parseErr)
	}
	removed, err := svc.PruneStaleNodes(context.Background(), time.Hour, NewAuditService(svc.store))
	if err != nil {
		t.Fatalf("PruneStaleNodes() error = %v", err)
	}
	if len(removed) != 1 || removed[0].ID != "node-stale" {
		t.Fatalf("PruneStaleNodes() = %+v, want only node-stale", removed)
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM srv_nodes WHERE id IN ('node-primary','node-fresh')`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("primary/fresh nodes remaining = %d, err=%v; want 2", count, err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM app_secret_revocations WHERE node_id='node-stale'`).Scan(&count); err != nil || count != 4 {
		t.Fatalf("stale-node secret revocations = %d, err=%v; want 4", count, err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM srv_replica_acks WHERE node_id='node-stale'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("stale-node replica acknowledgements = %d, err=%v; want 0", count, err)
	}
	for _, expected := range []struct {
		name    string
		version int
	}{
		{name: "installation_secret", version: 2},
		{name: "installation_secret", version: 3},
		{name: "cookie_signing_key", version: 1},
		{name: "cookie_signing_key", version: 2},
	} {
		var versionCount int
		if err := db.QueryRow(`SELECT COUNT(*) FROM app_secret_revocations WHERE node_id='node-stale' AND name=? AND version=?`, expected.name, expected.version).Scan(&versionCount); err != nil || versionCount != 1 {
			t.Fatalf("prune revocation %s version %d count=%d, err=%v; want 1", expected.name, expected.version, versionCount, err)
		}
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='cluster.node_pruned' AND target_type='cluster_node' AND target_id='node-stale'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("prune audit events = %d, err=%v; want 1", count, err)
	}
}
