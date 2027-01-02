package service

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/webappsgo/caslink/src/server/store"
)

func TestParseClusterSecretTimestampAcceptsPostgreSQLOffset(t *testing.T) {
	got, err := parseClusterSecretTimestamp("2026-12-21 02:39:55.480039+00")
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, time.December, 21, 2, 39, 55, 480039000, time.UTC)
	if !got.Equal(want) {
		t.Fatalf("parseClusterSecretTimestamp() = %s, want %s", got, want)
	}
}

func clusterHealthTestService(t *testing.T) *ClusterService {
	t.Helper()
	svc := newClusterTestStore(t)
	cache := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	t.Cleanup(func() { _ = cache.Close() })
	svc.store = store.NewTestClusterStoreFromStore(svc.store, "postgres", "redis", cache)
	if _, err := svc.store.ServerDB.Exec(`CREATE TABLE srv_nodes (
		id TEXT PRIMARY KEY,
		hostname TEXT NOT NULL,
		display_name VARCHAR(80) NOT NULL DEFAULT '',
		public_url VARCHAR(2048) NOT NULL DEFAULT '',
		ip_address TEXT NOT NULL DEFAULT '',
		version TEXT NOT NULL DEFAULT '',
		commit_hash TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'healthy',
		joined_at DATETIME NOT NULL,
		last_heartbeat DATETIME NOT NULL,
		uptime_seconds BIGINT NOT NULL DEFAULT 0,
		system_info TEXT NOT NULL DEFAULT '{}',
		installation_secret_version INTEGER NOT NULL DEFAULT 0,
		server_security_encryption_key_version INTEGER NOT NULL DEFAULT 0,
		cookie_signing_key_version INTEGER NOT NULL DEFAULT 0,
		csrf_token_secret_version INTEGER NOT NULL DEFAULT 0,
		learned_origins_version TEXT NOT NULL DEFAULT ''
	)`); err != nil {
		t.Fatalf("create cluster nodes table: %v", err)
	}
	if _, err := svc.store.ServerDB.Exec(`CREATE TABLE IF NOT EXISTS srv_cluster_state (key TEXT NOT NULL,node_id TEXT NOT NULL DEFAULT '',value TEXT NOT NULL,updated_at DATETIME NOT NULL,PRIMARY KEY(key,node_id))`); err != nil {
		t.Fatalf("create cluster metadata table: %v", err)
	}
	if _, err := svc.store.ServerDB.Exec(`CREATE TABLE IF NOT EXISTS srv_secrets (key TEXT PRIMARY KEY,value_enc TEXT NOT NULL,version INTEGER NOT NULL,updated_at DATETIME NOT NULL,updated_by TEXT NOT NULL DEFAULT '')`); err != nil {
		t.Fatalf("create cluster secrets table: %v", err)
	}
	if _, err := svc.store.ServerDB.Exec(`CREATE TABLE IF NOT EXISTS srv_config_meta (id INTEGER PRIMARY KEY,version INTEGER NOT NULL,updated_at INTEGER NOT NULL)`); err != nil {
		t.Fatalf("create cluster config metadata table: %v", err)
	}
	if _, err := svc.store.ServerDB.Exec(`INSERT INTO srv_config_meta(id,version,updated_at) VALUES(1,1,0)`); err != nil {
		t.Fatalf("seed cluster config metadata: %v", err)
	}
	return svc
}

func TestClusterEncryptionRotationWaitsForOnlineNodesAndRetiresAfterAcknowledgment(t *testing.T) {
	svc := clusterHealthTestService(t)
	if _, err := svc.store.ServerDB.Exec(`INSERT INTO srv_secrets(key,value_enc,version,updated_at) VALUES('security.encryption_key_rotation','enc:v1:test',4,CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	addClusterHealthNode(t, svc, "online", time.Now().UTC(), 0, 4, 0, 0)
	addClusterHealthNode(t, svc, "lagging", time.Now().UTC(), 0, 3, 0, 0)
	if err := svc.cleanupEncryptionKeyRotation(context.Background()); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := svc.store.ServerDB.QueryRow(`SELECT COUNT(*) FROM srv_secrets WHERE key='security.encryption_key_rotation'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("rotation envelope count = %d, want retained while an online node lags", count)
	}
	if _, err := svc.store.ServerDB.Exec(`UPDATE srv_nodes SET status='offline' WHERE id='lagging'`); err != nil {
		t.Fatal(err)
	}
	if err := svc.cleanupEncryptionKeyRotation(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := svc.store.ServerDB.QueryRow(`SELECT COUNT(*) FROM srv_secrets WHERE key='security.encryption_key_rotation'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("rotation envelope count = %d, want retired after every non-offline node acknowledged", count)
	}
	var version int
	if err := svc.store.ServerDB.QueryRow(`SELECT version FROM srv_config_meta WHERE id=1`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != 2 {
		t.Fatalf("cluster config version = %d, want 2 after envelope retirement", version)
	}
}

func addClusterHealthNode(t *testing.T, svc *ClusterService, id string, heartbeat time.Time, installation, encryption, cookie, csrf int64) {
	t.Helper()
	_, err := svc.store.ServerDB.Exec(`INSERT INTO srv_nodes (
		id,hostname,status,joined_at,last_heartbeat,system_info,
		installation_secret_version,server_security_encryption_key_version,
		cookie_signing_key_version,csrf_token_secret_version
	) VALUES(?,?,'healthy',?,?,?,?,?,?,?)`, id, id, heartbeat, heartbeat, "{}", installation, encryption, cookie, csrf)
	if err != nil {
		t.Fatalf("insert node %q: %v", id, err)
	}
}

func TestRecordHeartbeatPersistsUptimeForNodeList(t *testing.T) {
	svc := clusterHealthTestService(t)
	startedAt := time.Now().UTC().Add(-2 * time.Minute)
	if err := svc.RecordHeartbeat(context.Background(), "node-uptime", "v1", "abc123", startedAt); err != nil {
		t.Fatalf("RecordHeartbeat: %v", err)
	}
	nodes, err := svc.ListNodes(context.Background())
	if err != nil {
		t.Fatalf("ListNodes: %v", err)
	}
	for _, node := range nodes {
		if node.ID == "node-uptime" {
			if node.UptimeSeconds < 100 {
				t.Fatalf("persisted uptime = %d seconds, want at least 100", node.UptimeSeconds)
			}
			return
		}
	}
	t.Fatal("heartbeat node missing from list")
}

// Heartbeat age drives degraded/offline state, and an offline node remains in
// the shared list until it removes itself.
func TestRefreshNodeStatesAppliesHeartbeatThresholdsWithoutRemovingNodes(t *testing.T) {
	svc := clusterHealthTestService(t)
	now := time.Now().UTC()
	for _, item := range []struct {
		id  string
		age time.Duration
	}{
		{id: "fresh", age: 89 * time.Second},
		{id: "degraded", age: 91 * time.Second},
		{id: "near-offline", age: 299 * time.Second},
		{id: "offline", age: 301 * time.Second},
	} {
		addClusterHealthNode(t, svc, item.id, now.Add(-item.age), 0, 0, 0, 0)
	}

	if err := svc.RefreshNodeStates(context.Background()); err != nil {
		t.Fatalf("RefreshNodeStates: %v", err)
	}
	got := make(map[string]string)
	nodes, err := svc.ListNodes(context.Background())
	if err != nil {
		t.Fatalf("ListNodes: %v", err)
	}
	for _, node := range nodes {
		got[node.ID] = node.Status
	}
	want := map[string]string{
		"fresh":        "healthy",
		"degraded":     "degraded",
		"near-offline": "degraded",
		"offline":      "offline",
	}
	if len(got) != len(want) {
		t.Fatalf("ListNodes returned %d nodes, want all %d nodes: %#v", len(got), len(want), got)
	}
	for id, status := range want {
		if got[id] != status {
			t.Errorf("node %q status = %q, want %q", id, got[id], status)
		}
	}
}

// Secret-version drift is derived during rotation quorum checks and never
// replaces the heartbeat-derived status stored for a node.
func TestRefreshNodeStatesAppliesSecretVersionDriftGraceWindow(t *testing.T) {
	svc := clusterHealthTestService(t)
	db := svc.store.ServerDB
	if _, err := db.Exec(`INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,?,?)`, "installation_secret", "shared", 3, time.Now().UTC().Add(-8*24*time.Hour).Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert expired shared secret version: %v", err)
	}
	now := time.Now().UTC()
	addClusterHealthNode(t, svc, "expired-drift", now, 2, 0, 0, 0)
	if _, err := db.Exec(`INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,?,?)`, "cookie_signing_key", "shared", 2, time.Now().UTC().Add(-6*24*time.Hour).Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert recent shared secret version: %v", err)
	}
	addClusterHealthNode(t, svc, "recent-drift", now, 3, 0, 1, 0)
	addClusterHealthNode(t, svc, "current", now, 3, 0, 2, 0)

	if err := svc.RefreshNodeStates(context.Background()); err != nil {
		t.Fatalf("RefreshNodeStates with drift: %v", err)
	}
	statuses := make(map[string]string)
	for _, id := range []string{"expired-drift", "recent-drift", "current"} {
		var status string
		if err := db.QueryRow(`SELECT status FROM srv_nodes WHERE id=?`, id).Scan(&status); err != nil {
			t.Fatalf("read %s node status: %v", id, err)
		}
		statuses[id] = status
	}
	if statuses["expired-drift"] != "healthy" {
		t.Errorf("expired secret drift status = %q, want heartbeat-derived healthy", statuses["expired-drift"])
	}
	for _, id := range []string{"recent-drift", "current"} {
		if statuses[id] != "healthy" {
			t.Errorf("node %q status = %q, want healthy within secret grace window", id, statuses[id])
		}
	}

	if _, err := db.Exec(`UPDATE srv_nodes SET installation_secret_version=3 WHERE id='expired-drift'`); err != nil {
		t.Fatalf("simulate secret version refresh: %v", err)
	}
	if err := svc.RefreshNodeStates(context.Background()); err != nil {
		t.Fatalf("RefreshNodeStates after secret refresh: %v", err)
	}
	var recovered string
	if err := db.QueryRow(`SELECT status FROM srv_nodes WHERE id='expired-drift'`).Scan(&recovered); err != nil {
		t.Fatalf("read recovered node status: %v", err)
	}
	if recovered != "healthy" {
		t.Fatalf("recovered node status = %q, want healthy", recovered)
	}
}

func TestSecretRotationHealthRequiresCurrentLoadedNodeMajority(t *testing.T) {
	for _, test := range []struct {
		name       string
		versions   []int64
		wantQuorum bool
	}{
		{name: "majority current", versions: []int64{2, 2, 1}, wantQuorum: true},
		{name: "minority current", versions: []int64{2, 1, 1}},
	} {
		t.Run(test.name, func(t *testing.T) {
			svc := clusterHealthTestService(t)
			now := time.Now().UTC()
			if _, err := svc.store.ServerDB.Exec(`INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,?,?)`, "installation_secret", "current", 2, now.Add(-8*24*time.Hour).Format(time.RFC3339Nano)); err != nil {
				t.Fatal(err)
			}
			for index, version := range test.versions {
				addClusterHealthNode(t, svc, string(rune('a'+index)), now, version, 0, 0, 0)
			}
			err := svc.CheckSecretRotationHealth(context.Background())
			if test.wantQuorum && err != nil {
				t.Fatalf("CheckSecretRotationHealth() error = %v, want quorum", err)
			}
			if !test.wantQuorum && (err == nil || !strings.Contains(err.Error(), "cluster.rotation_aborted_no_quorum")) {
				t.Fatalf("CheckSecretRotationHealth() error = %v, want no-quorum rejection", err)
			}
		})
	}
}

func TestSecretRotationHealthAllowsFirstNodeBootstrap(t *testing.T) {
	svc := clusterHealthTestService(t)
	if err := svc.CheckSecretRotationHealth(context.Background()); err != nil {
		t.Fatalf("CheckSecretRotationHealth() with no registered nodes = %v, want bootstrap quorum of one", err)
	}
}

func TestSecretRotationHealthExcludesNodesBehindCookieOrCSRFVersions(t *testing.T) {
	for _, secret := range []string{"cookie_signing_key", "csrf_token_secret"} {
		t.Run(secret, func(t *testing.T) {
			svc := clusterHealthTestService(t)
			now := time.Now().UTC()
			if _, err := svc.store.ServerDB.Exec(`INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,?,?)`, secret, "current", 2, now.Add(-8*24*time.Hour).Format(time.RFC3339Nano)); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 3; i++ {
				cookie, csrf := int64(1), int64(1)
				if secret == "cookie_signing_key" {
					cookie = 2
				} else {
					csrf = 2
				}
				if i > 0 {
					if secret == "cookie_signing_key" {
						cookie = 1
					} else {
						csrf = 1
					}
				}
				addClusterHealthNode(t, svc, string(rune('a'+i)), now, 1, 0, cookie, csrf)
			}
			err := svc.CheckSecretRotationHealth(context.Background())
			if err == nil || !strings.Contains(err.Error(), "cluster.rotation_aborted_no_quorum") {
				t.Fatalf("CheckSecretRotationHealth() error = %v, want no quorum for stale %s versions", err, secret)
			}
		})
	}
}

// A failed joiner-side registration leaves the already-consumed token
// unbound, so its used_by field accurately records that step 8 did not finish.
func TestRegisterJoinedNodeKeepsConsumedTokenUnboundWhenNodeInsertFails(t *testing.T) {
	svc := newClusterTestStore(t)
	db := svc.store.ServerDB
	if _, err := db.Exec(`CREATE TABLE srv_nodes (
		id TEXT PRIMARY KEY,
		hostname TEXT NOT NULL,
		display_name TEXT NOT NULL DEFAULT '',
		public_url TEXT NOT NULL DEFAULT '',
		ip_address TEXT NOT NULL DEFAULT '',
		version TEXT NOT NULL DEFAULT '',
		commit_hash TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL CHECK (status = 'offline'),
		joined_at DATETIME NOT NULL,
		last_heartbeat DATETIME NOT NULL,
		uptime_seconds BIGINT NOT NULL DEFAULT 0,
		system_info TEXT NOT NULL DEFAULT '{}'
	)`); err != nil {
		t.Fatalf("create constrained nodes table: %v", err)
	}

	ctx := context.Background()
	token, err := svc.GenerateJoinToken(ctx, "host-rollback.example.com", "rollback", "admin")
	if err != nil {
		t.Fatalf("GenerateJoinToken: %v", err)
	}
	if err := svc.ValidateAndConsume(ctx, token, "host-rollback.example.com"); err != nil {
		t.Fatalf("consume join token: %v", err)
	}
	records, err := svc.ListJoinTokens(ctx, 10)
	if err != nil || len(records) != 1 {
		t.Fatalf("list consumed join token: records=%+v err=%v", records, err)
	}
	if err := svc.RegisterJoinedNode(ctx, records[0].ID, NodeIdentity{ID: "node-rollback", DisplayName: "Rollback node", PublicURL: "https://node.example.com"}, "host-rollback.example.com", "", "v1", "commit", "{}"); err == nil {
		t.Fatal("RegisterJoinedNode succeeded despite the node row constraint")
	}

	joinTokens, err := svc.ListJoinTokens(ctx, 10)
	if err != nil {
		t.Fatalf("ListJoinTokens after failed registration: %v", err)
	}
	if len(joinTokens) != 1 || joinTokens[0].Status() != "used" || joinTokens[0].UsedBy != "" {
		t.Fatalf("failed registration did not preserve consumed-but-unbound token state: %+v", joinTokens)
	}
	var nodeCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM srv_nodes`).Scan(&nodeCount); err != nil {
		t.Fatalf("count nodes after failed registration: %v", err)
	}
	if nodeCount != 0 {
		t.Fatalf("failed registration left %d node rows, want 0", nodeCount)
	}
}

func TestRegisterJoinedNodeBindsConsumedTokenAndOwnIdentityAtomically(t *testing.T) {
	svc := newClusterTestStore(t)
	st := svc.store
	if _, err := st.ServerDB.Exec(`CREATE TABLE srv_nodes (
		id TEXT PRIMARY KEY, hostname TEXT NOT NULL, display_name TEXT NOT NULL DEFAULT '',
		public_url TEXT NOT NULL DEFAULT '', ip_address TEXT NOT NULL DEFAULT '',
		version TEXT NOT NULL DEFAULT '', commit_hash TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'healthy',
		joined_at DATETIME NOT NULL, last_heartbeat DATETIME NOT NULL,
		uptime_seconds BIGINT NOT NULL DEFAULT 0, system_info TEXT NOT NULL DEFAULT '{}',
		installation_secret_version INTEGER NOT NULL DEFAULT 0,
		server_security_encryption_key_version INTEGER NOT NULL DEFAULT 0,
		cookie_signing_key_version INTEGER NOT NULL DEFAULT 0,
		csrf_token_secret_version INTEGER NOT NULL DEFAULT 0,
		learned_origins_version TEXT NOT NULL DEFAULT ''
	)`); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	token, err := svc.GenerateJoinToken(ctx, "joiner.example.com", "joiner", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.ValidateAndConsume(ctx, token, "joiner.example.com"); err != nil {
		t.Fatalf("consume join token: %v", err)
	}
	records, err := svc.ListJoinTokens(ctx, 10)
	if err != nil || len(records) != 1 {
		t.Fatalf("list consumed token: records=%+v err=%v", records, err)
	}
	identity := NodeIdentity{ID: "joiner-1", DisplayName: "Joiner One", PublicURL: "https://joiner.example.com"}
	if err := svc.RegisterJoinedNode(ctx, records[0].ID, identity, "joiner.example.com", "192.0.2.15", "v1", "commit", "{}"); err != nil {
		t.Fatalf("register joined node: %v", err)
	}
	var nodeID, displayName, publicURL, usedBy string
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT id,display_name,public_url FROM srv_nodes WHERE id=?`, identity.ID).Scan(&nodeID, &displayName, &publicURL); err != nil {
		t.Fatal(err)
	}
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT used_by FROM srv_cluster_join_tokens WHERE id=?`, records[0].ID).Scan(&usedBy); err != nil {
		t.Fatal(err)
	}
	if nodeID != identity.ID || displayName != identity.DisplayName || publicURL != identity.PublicURL || usedBy != identity.ID {
		t.Fatalf("registered identity/token = %q/%q/%q/%q", nodeID, displayName, publicURL, usedBy)
	}
}

func TestRegisterAutomatedJoinedNodeDoesNotRequireOrCreateJoinToken(t *testing.T) {
	svc := newClusterTestStore(t)
	st := svc.store
	if _, err := st.ServerDB.Exec(`CREATE TABLE srv_nodes (
		id TEXT PRIMARY KEY, hostname TEXT NOT NULL, display_name TEXT NOT NULL DEFAULT '',
		public_url TEXT NOT NULL DEFAULT '', ip_address TEXT NOT NULL DEFAULT '',
		version TEXT NOT NULL DEFAULT '', commit_hash TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'healthy', joined_at DATETIME NOT NULL,
		last_heartbeat DATETIME NOT NULL, uptime_seconds BIGINT NOT NULL DEFAULT 0,
		system_info TEXT NOT NULL DEFAULT '{}', installation_secret_version INTEGER NOT NULL DEFAULT 0,
		server_security_encryption_key_version INTEGER NOT NULL DEFAULT 0,
		cookie_signing_key_version INTEGER NOT NULL DEFAULT 0,
		csrf_token_secret_version INTEGER NOT NULL DEFAULT 0, learned_origins_version TEXT NOT NULL DEFAULT ''
	)`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ServerDB.Exec(`CREATE TABLE audit_log (
		id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp INTEGER NOT NULL, level TEXT NOT NULL,
		category TEXT NOT NULL, action TEXT NOT NULL, actor_type TEXT, actor_id TEXT,
		actor_ip TEXT, target_type TEXT, target_id TEXT, details TEXT, success INTEGER NOT NULL
	)`); err != nil {
		t.Fatal(err)
	}
	identity := NodeIdentity{ID: "joiner-1", DisplayName: "Joiner One", PublicURL: "https://joiner.example.com"}
	if err := svc.RegisterAutomatedJoinedNode(context.Background(), identity, "joiner.example.com", "192.0.2.15", "v1", "commit", "{}"); err != nil {
		t.Fatalf("register automated node: %v", err)
	}
	if err := svc.RegisterAutomatedJoinedNode(context.Background(), identity, "joiner.example.com", "192.0.2.15", "v1", "commit", "{}"); err != nil {
		t.Fatalf("retry automated registration: %v", err)
	}
	var nodeID string
	if err := st.ServerDB.QueryRow(`SELECT id FROM srv_nodes WHERE hostname=?`, "joiner.example.com").Scan(&nodeID); err != nil {
		t.Fatal(err)
	}
	var tokenCount int
	if err := st.ServerDB.QueryRow(`SELECT COUNT(*) FROM srv_cluster_join_tokens`).Scan(&tokenCount); err != nil {
		t.Fatal(err)
	}
	if nodeID != identity.ID || tokenCount != 0 {
		t.Fatalf("automated registration node=%q token rows=%d; want %q and zero", nodeID, tokenCount, identity.ID)
	}
	var nodeCount, auditCount int
	if err := st.ServerDB.QueryRow(`SELECT COUNT(*) FROM srv_nodes WHERE hostname=?`, "joiner.example.com").Scan(&nodeCount); err != nil {
		t.Fatal(err)
	}
	if err := st.ServerDB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='cluster.node_joined' AND details LIKE '%via: api_key%'`).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if nodeCount != 1 || auditCount != 1 {
		t.Fatalf("automated retry rows: nodes=%d audit=%d; want one each", nodeCount, auditCount)
	}
}
