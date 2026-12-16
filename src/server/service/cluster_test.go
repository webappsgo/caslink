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
		`CREATE TABLE IF NOT EXISTS app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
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
	if _, err := svc.store.ServerDB.Exec(`CREATE TABLE IF NOT EXISTS srv_cluster_state (key TEXT NOT NULL,node_id TEXT NOT NULL DEFAULT '',value TEXT NOT NULL,updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,PRIMARY KEY(key,node_id))`); err != nil {
		t.Fatalf("create cluster state: %v", err)
	}
	key := strings.Repeat("k", 64)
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
	if _, err := svc.store.ServerDB.Exec(`INSERT INTO srv_cluster_state(key,node_id,value) VALUES('cluster_id','','cluster-a'),('primary_node_id','','node-a')`); err != nil {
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
		if _, err := svc.store.ServerDB.Exec(`INSERT INTO app_secrets(name,value,version) VALUES(?,?,?)`, name, "value", version); err != nil {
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
	secrets := []byte("server:\n  security:\n    encryption_key: " + encryptionKey + "\n    encryption_key_version: 7\n")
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
		t.Fatalf("heartbeatVersions() = (%d,%d,%d,%d,%q), want loaded versions (3,6,3,2,\"123\")", installation, encryption, cookie, csrf, origins)
	}
}

func TestPrimaryNodeIDUsesLowestHealthyNodeID(t *testing.T) {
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
	got, err := svc.primaryNodeID(context.Background())
	if err != nil {
		t.Fatalf("primaryNodeID() error = %v", err)
	}
	if got != "node-a" {
		t.Fatalf("primaryNodeID() = %q, want lowest healthy ID node-a", got)
	}
	if _, err := svc.store.ServerDB.Exec(`UPDATE srv_nodes SET status='offline' WHERE id='node-a'`); err != nil {
		t.Fatal(err)
	}
	got, err = svc.primaryNodeID(context.Background())
	if err != nil || got != "node-z" {
		t.Fatalf("primaryNodeID() after primary failure = %q, err=%v; want node-z", got, err)
	}
	if _, err := svc.store.ServerDB.Exec(`UPDATE srv_nodes SET status='healthy' WHERE id='node-a'`); err != nil {
		t.Fatal(err)
	}
	got, err = svc.primaryNodeID(context.Background())
	if err != nil || got != "node-z" {
		t.Fatalf("primaryNodeID() after former primary returns = %q, err=%v; want sticky node-z", got, err)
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
		`CREATE TABLE IF NOT EXISTS app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1)`,
		`CREATE TABLE app_secret_revocations (name TEXT NOT NULL, version INTEGER NOT NULL, node_id TEXT NOT NULL, revoked_at DATETIME NOT NULL, PRIMARY KEY(name,version,node_id))`,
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
		if _, err := db.Exec(`INSERT INTO app_secrets(name,value,version) VALUES(?,?,?)`, name, "encoded", version); err != nil {
			t.Fatal(err)
		}
	}
	if err := svc.RemoveSelf(context.Background(), "node-a"); err != nil {
		t.Fatalf("RemoveSelf() error = %v", err)
	}
	var ownNodes, remainingNodes, revocations int
	if err := db.QueryRow(`SELECT COUNT(*) FROM srv_nodes WHERE id='node-a'`).Scan(&ownNodes); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM srv_nodes WHERE id='node-b'`).Scan(&remainingNodes); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM app_secret_revocations WHERE node_id='node-a'`).Scan(&revocations); err != nil {
		t.Fatal(err)
	}
	if ownNodes != 0 || remainingNodes != 1 || revocations != 2 {
		t.Fatalf("RemoveSelf() results: own=%d remaining=%d revocations=%d; want 0, 1, 2", ownNodes, remainingNodes, revocations)
	}
	var installationVersion, cookieVersion int
	if err := db.QueryRow(`SELECT version FROM app_secret_revocations WHERE node_id='node-a' AND name='installation_secret'`).Scan(&installationVersion); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT version FROM app_secret_revocations WHERE node_id='node-a' AND name='cookie_signing_key'`).Scan(&cookieVersion); err != nil {
		t.Fatal(err)
	}
	if installationVersion != 2 || cookieVersion != 1 {
		t.Fatalf("RemoveSelf() revocations = installation:%d cookie:%d; want held versions 2 and 1", installationVersion, cookieVersion)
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
		`CREATE TABLE app_secret_revocations (name TEXT NOT NULL, version INTEGER NOT NULL, node_id TEXT NOT NULL, revoked_at DATETIME NOT NULL, PRIMARY KEY(name,version,node_id))`,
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
	}{{"node-primary", time.Minute, 3, 2, 2}, {"node-fresh", time.Minute, 3, 2, 2}, {"node-stale", 2 * time.Hour, 2, 0, 1}} {
		if _, err := db.Exec(`INSERT INTO srv_nodes (id,hostname,status,joined_at,last_heartbeat,installation_secret_version,cookie_signing_key_version,csrf_token_secret_version) VALUES(?,?,'healthy',?,?,?,?,?)`, node.id, node.id, now, now.Add(-node.age), node.installation, node.cookie, node.csrf); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO srv_cluster_state(key,node_id,value) VALUES('primary_node_id','','node-primary')`); err != nil {
		t.Fatal(err)
	}
	for name, version := range map[string]int{"installation_secret": 3, "cookie_signing_key": 2} {
		if _, err := db.Exec(`INSERT INTO app_secrets(name,value,version) VALUES(?,?,?)`, name, "encoded", version); err != nil {
			t.Fatal(err)
		}
	}
	svc.SetLocalIdentity(NodeIdentity{ID: "node-primary"})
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
	if err := db.QueryRow(`SELECT COUNT(*) FROM app_secret_revocations WHERE node_id='node-stale'`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("stale-node secret revocations = %d, err=%v; want 2", count, err)
	}
	var staleInstallationVersion, staleCookieVersion int
	if err := db.QueryRow(`SELECT version FROM app_secret_revocations WHERE node_id='node-stale' AND name='installation_secret'`).Scan(&staleInstallationVersion); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT version FROM app_secret_revocations WHERE node_id='node-stale' AND name='cookie_signing_key'`).Scan(&staleCookieVersion); err != nil {
		t.Fatal(err)
	}
	if staleInstallationVersion != 2 || staleCookieVersion != 1 {
		t.Fatalf("prune revocations = installation:%d cookie:%d; want held versions 2 and 1", staleInstallationVersion, staleCookieVersion)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='cluster.node_pruned' AND target_type='cluster_node' AND target_id='node-stale'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("prune audit events = %d, err=%v; want 1", count, err)
	}
}
