package service

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/mem"

	"github.com/webappsgo/caslink/src/config"
	appmetrics "github.com/webappsgo/caslink/src/metrics"
	"github.com/webappsgo/caslink/src/server/store"
)

// joinTokenPrefix is the fixed prefix for cluster join tokens (AI.md PART 34
// "Token Rules": format node_{random_32_chars}).
const joinTokenPrefix = "node_"

// joinTokenTTL is how long a freshly generated join token remains valid
// (AI.md PART 34: valid for 15 minutes).
const joinTokenTTL = 15 * time.Minute

// joinTokenLockout is the reuse-lockout window applied once a token is consumed
// (AI.md PART 34: 90-day lockout prevents replay attacks).
const joinTokenLockout = 90 * 24 * time.Hour

// JoinTokenRecord is the display-safe view of a stored cluster join token.
// It deliberately never carries the plaintext or the SHA-256 hash.
type JoinTokenRecord struct {
	ID           string
	Hostname     string
	Label        string
	CreatedBy    string
	CreatedAt    time.Time
	ExpiresAt    time.Time
	UsedAt       *time.Time
	UsedBy       string
	LockoutUntil *time.Time
}

// Status returns a human-readable lifecycle state for display.
func (r JoinTokenRecord) Status() string {
	if r.UsedAt != nil {
		return "used"
	}
	if time.Now().After(r.ExpiresAt) {
		return "expired"
	}
	return "pending"
}

// ClusterService issues and validates cluster join tokens (AI.md PART 10 /
// PART 34). Tokens live in server.db (srv_cluster_join_tokens); only the
// SHA-256 hash is stored. This service covers the token-issuance and
// token-consumption halves of the join flow; the remote-database bootstrap
// handshake that actually migrates a node onto the shared cluster DB is a
// separate, infrastructure-gated concern.
type ClusterService struct {
	store           *store.Store
	configDir       string
	dataDir         string
	torStatus       func() ClusterTorStatus
	identity        NodeIdentity
	instanceIDValue string
	driftMu         sync.Mutex
	lastDrift       map[string]int64
	secretSyncMu    sync.Mutex
	secretHash      string
	secretVersion   int64
	secretSynced    bool
	loadedVersionMu sync.RWMutex
	loadedVersions  map[string]int64
}

func (s *ClusterService) secretSyncSnapshot() (string, int64, bool) {
	return s.secretHash, s.secretVersion, s.secretSynced
}

func (s *ClusterService) recordSecretSync(hash string, version int64) {
	s.secretHash = hash
	s.secretVersion = version
	s.secretSynced = true
}

// SetLoadedSecretVersions records versions currently active in this process.
// Heartbeats must report loaded versions rather than values another node wrote.
func (s *ClusterService) SetLoadedSecretVersions(versions map[string]int64) {
	if s == nil {
		return
	}
	s.loadedVersionMu.Lock()
	s.loadedVersions = make(map[string]int64, len(versions))
	for name, version := range versions {
		s.loadedVersions[name] = version
	}
	s.loadedVersionMu.Unlock()
}

func (s *ClusterService) loadedSecretVersion(name string) (int64, bool) {
	s.loadedVersionMu.RLock()
	defer s.loadedVersionMu.RUnlock()
	version, ok := s.loadedVersions[name]
	return version, ok
}

type ClusterTorStatus struct {
	Enabled      bool   `json:"enabled"`
	Running      bool   `json:"running"`
	Status       string `json:"status"`
	OnionAddress string `json:"onion_address"`
}

const clusterSecretGracePeriod = 7 * 24 * time.Hour

type clusterSecretVersion struct {
	version   int64
	updatedAt time.Time
}

// SetConfigDir supplies the local secrets file used for heartbeat version reporting.
func (s *ClusterService) SetConfigDir(configDir string) {
	s.configDir = configDir
	if configDir == "" {
		return
	}
	cfg, err := config.LoadServerConfigFromDir(configDir)
	if err != nil {
		return
	}
	identity := NodeIdentity{
		ID: cfg.Server.Cluster.NodeID, DisplayName: cfg.Server.Cluster.DisplayName,
		PublicURL: cfg.Server.Cluster.PublicURL,
	}
	if identity.ID == "" || identity.DisplayName == "" {
		defaults := defaultNodeIdentity(cfg.Server.FQDN)
		needsSave := false
		if identity.ID == "" {
			identity.ID = defaults.ID
			needsSave = true
		}
		if identity.DisplayName == "" {
			identity.DisplayName = defaults.DisplayName
			needsSave = true
		}
		if identity.PublicURL == "" {
			identity.PublicURL = defaults.PublicURL
			needsSave = true
		}
		if needsSave {
			if err := config.SetServerValues(configDir, map[string]any{
				"server.cluster.node_id": identity.ID, "server.cluster.display_name": identity.DisplayName,
				"server.cluster.public_url": identity.PublicURL,
			}); err != nil {
				return
			}
		}
	}
	s.SetLocalIdentity(identity)
}

// SetDataDir supplies the local filesystem path reported in cluster health data.
func (s *ClusterService) SetDataDir(dataDir string) { s.dataDir = dataDir }

// SetTorStatusProvider supplies this node's local managed Tor state for its
// next cluster heartbeat.
func (s *ClusterService) SetTorStatusProvider(provider func() ClusterTorStatus) {
	s.torStatus = provider
}

var ErrClusterNodeRemoved = fmt.Errorf("cluster node removed")

var ErrClusterNodeExists = fmt.Errorf("cluster node identity already exists")

var ErrClusterNodeNotFound = errors.New("cluster node not found")

// ClusterNode is the safe-to-display health record for a server node.
type ClusterNode struct {
	ID            string
	DisplayName   string
	PublicURL     string
	Hostname      string
	IPAddress     string
	Version       string
	CommitHash    string
	Status        string
	JoinedAt      time.Time
	LastHeartbeat time.Time
	UptimeSeconds int64
	SystemInfo    string
}

// ClusterNodeID uses the host name as the stable default identity.
func ClusterNodeID() string {
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		return "localhost"
	}
	return hostname
}

func localNodeIP() string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			ip, _, err := net.ParseCIDR(addr.String())
			if err == nil && ip.To4() != nil {
				return ip.String()
			}
		}
	}
	return ""
}

func (s *ClusterService) heartbeatVersions(ctx context.Context) (int64, int64, int64, int64, string, error) {
	var installationVersion, cookieVersion, csrfVersion int64
	for name, dest := range map[string]*int64{
		"installation_secret": &installationVersion,
		"cookie_signing_key":  &cookieVersion,
		"csrf_token_secret":   &csrfVersion,
	} {
		if err := s.store.ServerDB.QueryRowContext(ctx, `SELECT COALESCE(MAX(version),0) FROM app_secrets WHERE name=?`, name).Scan(dest); err != nil {
			return 0, 0, 0, 0, "", fmt.Errorf("read cluster secret version %s: %w", name, err)
		}
	}
	if version, loaded := s.loadedSecretVersion("installation_secret"); loaded {
		installationVersion = version
	}
	var encryptionVersion int64
	if s.configDir != "" {
		value, _, err := config.GetSecretValue(s.configDir, "security.encryption_key_version")
		if err != nil {
			return 0, 0, 0, 0, "", fmt.Errorf("read local encryption key version: %w", err)
		}
		if value != "" {
			encryptionVersion, err = strconv.ParseInt(value, 10, 64)
			if err != nil {
				return 0, 0, 0, 0, "", fmt.Errorf("parse local encryption key version: %w", err)
			}
		}
	}
	if version, loaded := s.loadedSecretVersion("encryption_key"); loaded {
		encryptionVersion = version
	}
	var originsVersion string
	if err := s.store.ServerDB.QueryRowContext(ctx, `SELECT COALESCE(MAX(observed_at),'') FROM learned_origins`).Scan(&originsVersion); err != nil {
		return 0, 0, 0, 0, "", fmt.Errorf("read learned origin version: %w", err)
	}
	return installationVersion, encryptionVersion, cookieVersion, csrfVersion, originsVersion, nil
}

// CheckSecretRotationHealth rejects degraded clusters and requires a heartbeat
// majority whose loaded shared app secrets are current enough to participate.
func (s *ClusterService) CheckSecretRotationHealth(ctx context.Context) error {
	if s == nil || s.store == nil {
		return errors.New("cluster health service is unavailable")
	}
	if err := s.RefreshNodeStates(ctx); err != nil {
		return fmt.Errorf("refresh cluster health for secret rotation: %w", err)
	}
	shared, err := s.sharedSecretVersions(ctx)
	if err != nil {
		return err
	}
	rows, err := s.store.ServerDB.QueryContext(ctx, `SELECT id,status,installation_secret_version,cookie_signing_key_version,csrf_token_secret_version FROM srv_nodes ORDER BY id`)
	if err != nil {
		return fmt.Errorf("read cluster node health: %w", err)
	}
	active, healthy := 0, 0
	degraded := ""
	now := time.Now().UTC()
	for rows.Next() {
		var id, status string
		var installationVersion, cookieVersion, csrfVersion int64
		if err := rows.Scan(&id, &status, &installationVersion, &cookieVersion, &csrfVersion); err != nil {
			return errors.Join(err, rows.Close())
		}
		if status == "offline" {
			continue
		}
		active++
		if status == "degraded" && degraded == "" {
			degraded = id
		}
		if status != "healthy" {
			continue
		}
		stale := secretVersionStale(shared, "installation_secret", installationVersion, now) ||
			secretVersionStale(shared, "cookie_signing_key", cookieVersion, now) ||
			secretVersionStale(shared, "csrf_token_secret", csrfVersion, now)
		if !stale {
			healthy++
		}
	}
	if err := rows.Err(); err != nil {
		return errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return err
	}
	// The first node rotates shared secrets before its startup heartbeat creates
	// the initial node row. With no registered nodes, this is single-node
	// bootstrap and the quorum is one.
	if active == 0 {
		return nil
	}
	if degraded != "" {
		return fmt.Errorf("node %s reports degraded; cluster secret rotation is refused", degraded)
	}
	quorum := active/2 + 1
	if active == 0 || healthy < quorum {
		cause := fmt.Errorf("cluster.rotation_aborted_no_quorum: %d of %d active nodes are eligible; %d required", healthy, active, quorum)
		auditErr := NewAuditService(s.store).RecordEvent(ctx, nil, "system", "cluster.rotation_aborted_no_quorum", "secret rotation", fmt.Sprintf("eligible_nodes=%d active_nodes=%d required=%d", healthy, active, quorum), "", "")
		return errors.Join(cause, auditErr)
	}
	return nil
}

func secretVersionStale(shared map[string]clusterSecretVersion, name string, loaded int64, now time.Time) bool {
	current, exists := shared[name]
	return exists && loaded < current.version && now.Sub(current.updatedAt) > clusterSecretGracePeriod
}

func (s *ClusterService) clusterSystemInfo(ctx context.Context) string {
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	data := map[string]any{
		"go_version": runtime.Version(), "cpu_count": runtime.NumCPU(),
		"goos": runtime.GOOS, "goarch": runtime.GOARCH,
		"memory_alloc_bytes": memory.Alloc, "memory_sys_bytes": memory.Sys,
	}
	if usage, err := mem.VirtualMemory(); err == nil {
		data["memory_total_bytes"] = usage.Total
		data["memory_used_bytes"] = usage.Used
		data["memory_used_percent"] = usage.UsedPercent
	}
	if percentages, err := cpu.Percent(100*time.Millisecond, false); err == nil && len(percentages) > 0 && !math.IsNaN(percentages[0]) && !math.IsInf(percentages[0], 0) {
		data["cpu_usage_percent"] = percentages[0]
	}
	if total, free, err := appmetrics.DiskCapacity(s.dataDir); err == nil {
		data["disk_total_bytes"] = total
		data["disk_free_bytes"] = free
		data["disk_used_bytes"] = total - free
	}
	if s.store != nil && s.store.ServerDB != nil {
		started := time.Now()
		pingCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		err := s.store.ServerDB.PingContext(pingCtx)
		cancel()
		if err != nil {
			data["database_status"] = "unavailable"
		} else {
			data["database_status"] = "connected"
		}
		data["database_latency_ms"] = time.Since(started).Milliseconds()
	} else {
		data["database_status"] = "unavailable"
	}
	if s.torStatus != nil {
		data["tor"] = s.torStatus()
	} else {
		data["tor"] = ClusterTorStatus{Status: "unavailable"}
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return "{}"
	}
	return string(encoded)
}

// RecordHeartbeat registers or refreshes this node. It is called only when
// the configured database supports shared cluster state.
func (s *ClusterService) RecordHeartbeat(ctx context.Context, nodeID, version, commit string, startedAt time.Time) error {
	if s == nil || s.store == nil || s.store.ServerDB == nil || !s.store.ClusterEnabled() {
		return nil
	}
	identity := s.LocalIdentity()
	if s.configDir != "" && identity.ID != "" {
		nodeID = identity.ID
	} else if nodeID == "" {
		nodeID = ClusterNodeID()
	}
	hostname := ClusterNodeID()
	now := time.Now().UTC()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	installationVersion, encryptionVersion, cookieVersion, csrfVersion, originsVersion, err := s.heartbeatVersions(ctx)
	if err != nil {
		return err
	}
	query := `INSERT INTO srv_nodes
		(id,hostname,display_name,public_url,ip_address,version,commit_hash,status,joined_at,last_heartbeat,uptime_seconds,system_info,installation_secret_version,server_security_encryption_key_version,cookie_signing_key_version,csrf_token_secret_version,learned_origins_version)
		VALUES(?,?,?,?,?,?,?,'healthy',?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET hostname=excluded.hostname,display_name=excluded.display_name,public_url=excluded.public_url,ip_address=excluded.ip_address,
		version=excluded.version,commit_hash=excluded.commit_hash,status='healthy',
		last_heartbeat=excluded.last_heartbeat,uptime_seconds=excluded.uptime_seconds,system_info=excluded.system_info,
		installation_secret_version=excluded.installation_secret_version,
		server_security_encryption_key_version=excluded.server_security_encryption_key_version,
		cookie_signing_key_version=excluded.cookie_signing_key_version,
		csrf_token_secret_version=excluded.csrf_token_secret_version,learned_origins_version=excluded.learned_origins_version`
	if s.store.DriverName() == "mysql" || s.store.DriverName() == "mariadb" {
		query = `INSERT INTO srv_nodes
			(id,hostname,display_name,public_url,ip_address,version,commit_hash,status,joined_at,last_heartbeat,uptime_seconds,system_info,installation_secret_version,server_security_encryption_key_version,cookie_signing_key_version,csrf_token_secret_version,learned_origins_version)
			VALUES(?,?,?,?,?,?,?,'healthy',?,?,?,?,?,?,?,?,?)
			ON DUPLICATE KEY UPDATE hostname=VALUES(hostname),display_name=VALUES(display_name),public_url=VALUES(public_url),ip_address=VALUES(ip_address),
			version=VALUES(version),commit_hash=VALUES(commit_hash),status='healthy',
			last_heartbeat=VALUES(last_heartbeat),uptime_seconds=VALUES(uptime_seconds),system_info=VALUES(system_info),
			installation_secret_version=VALUES(installation_secret_version),
			server_security_encryption_key_version=VALUES(server_security_encryption_key_version),
			cookie_signing_key_version=VALUES(cookie_signing_key_version),csrf_token_secret_version=VALUES(csrf_token_secret_version),
			learned_origins_version=VALUES(learned_origins_version)`
	}
	_, err = s.store.ServerDB.ExecContext(ctx, query, nodeID, hostname, identity.DisplayName, identity.PublicURL, localNodeIP(), version, commit, now, now, nodeUptimeSeconds(startedAt, now), s.clusterSystemInfo(ctx), installationVersion, encryptionVersion, cookieVersion, csrfVersion, originsVersion)
	if err != nil {
		return fmt.Errorf("record cluster heartbeat: %w", err)
	}
	return s.RefreshNodeStates(ctx)
}

// RecordJoinedHeartbeat updates only an existing node row; a missing row means
// the cluster administrator removed this node and local cleanup must run.
func (s *ClusterService) RecordJoinedHeartbeat(ctx context.Context, nodeID, version, commit string, startedAt time.Time) error {
	if s == nil || s.store == nil || s.store.ServerDB == nil || !s.store.ClusterEnabled() {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	identity := s.LocalIdentity()
	if s.configDir != "" && identity.ID != "" {
		nodeID = identity.ID
	} else if nodeID == "" {
		nodeID = ClusterNodeID()
	}
	installationVersion, encryptionVersion, cookieVersion, csrfVersion, originsVersion, err := s.heartbeatVersions(ctx)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	result, err := s.store.ServerDB.ExecContext(ctx, `UPDATE srv_nodes SET hostname=?,display_name=?,public_url=?,ip_address=?,version=?,commit_hash=?,status='healthy',last_heartbeat=?,uptime_seconds=?,system_info=?,installation_secret_version=?,server_security_encryption_key_version=?,cookie_signing_key_version=?,csrf_token_secret_version=?,learned_origins_version=? WHERE id=?`, ClusterNodeID(), identity.DisplayName, identity.PublicURL, localNodeIP(), version, commit, now, nodeUptimeSeconds(startedAt, now), s.clusterSystemInfo(ctx), installationVersion, encryptionVersion, cookieVersion, csrfVersion, originsVersion, nodeID)
	if err != nil {
		return fmt.Errorf("record cluster heartbeat: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count == 0 {
		var exists int
		if err := s.store.ServerDB.QueryRowContext(ctx, `SELECT 1 FROM srv_nodes WHERE id=?`, nodeID).Scan(&exists); err == sql.ErrNoRows {
			return ErrClusterNodeRemoved
		} else if err != nil {
			return fmt.Errorf("verify cluster node after heartbeat: %w", err)
		}
	}
	return s.RefreshNodeStates(ctx)
}

func nodeUptimeSeconds(startedAt, now time.Time) int64 {
	if startedAt.IsZero() || !now.After(startedAt) {
		return 0
	}
	return int64(now.Sub(startedAt).Seconds())
}

// RefreshNodeStates derives peer health from the last heartbeat.
func (s *ClusterService) RefreshNodeStates(ctx context.Context) error {
	if s == nil || s.store == nil || s.store.ServerDB == nil || !s.store.ClusterEnabled() {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	secretVersions, err := s.sharedSecretVersions(ctx)
	if err != nil {
		return err
	}
	rows, err := s.store.ServerDB.QueryContext(ctx, `SELECT id,last_heartbeat,installation_secret_version,cookie_signing_key_version,csrf_token_secret_version FROM srv_nodes`)
	if err != nil {
		return fmt.Errorf("list cluster heartbeats: %w", err)
	}
	type state struct {
		id       string
		seen     time.Time
		versions map[string]int64
	}
	var states []state
	for rows.Next() {
		var item state
		var installation, cookie, csrf int64
		if err := rows.Scan(&item.id, &item.seen, &installation, &cookie, &csrf); err != nil {
			return errors.Join(err, rows.Close())
		}
		item.versions = map[string]int64{
			"installation_secret": installation,
			"cookie_signing_key":  cookie,
			"csrf_token_secret":   csrf,
		}
		states = append(states, item)
	}
	if err := rows.Err(); err != nil {
		return errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close cluster heartbeat rows: %w", err)
	}
	now := time.Now().UTC()
	primaryID, primaryErr := s.primaryNodeID(ctx)
	if primaryErr != nil {
		return primaryErr
	}
	for _, item := range states {
		status := "healthy"
		age := now.Sub(item.seen)
		if age >= 5*time.Minute {
			status = "offline"
		} else if age >= 90*time.Second {
			status = "degraded"
		}
		for name, loadedVersion := range item.versions {
			shared, exists := secretVersions[name]
			if !exists || loadedVersion >= shared.version {
				s.clearSecretDrift(item.id, name)
				continue
			}
			delta := shared.version - loadedVersion
			if primaryID == ClusterNodeID() {
				s.logSecretDrift(item.id, name, delta)
			}
		}
		if _, err := s.store.ServerDB.ExecContext(ctx, `UPDATE srv_nodes SET status=? WHERE id=?`, status, item.id); err != nil {
			return fmt.Errorf("update cluster node status: %w", err)
		}
	}
	return nil
}

func (s *ClusterService) sharedSecretVersions(ctx context.Context) (map[string]clusterSecretVersion, error) {
	rows, err := s.store.ServerDB.QueryContext(ctx, `SELECT name,version,updated_at FROM app_secrets WHERE name IN (?,?,?)`, "installation_secret", "cookie_signing_key", "csrf_token_secret")
	if err != nil {
		return nil, fmt.Errorf("read shared cluster secret versions: %w", err)
	}
	versions := make(map[string]clusterSecretVersion, 3)
	for rows.Next() {
		var name, updatedAt string
		var version int64
		if err := rows.Scan(&name, &version, &updatedAt); err != nil {
			return nil, fmt.Errorf("read shared cluster secret version: %w", errors.Join(err, rows.Close()))
		}
		parsed, err := parseClusterSecretTimestamp(updatedAt)
		if err != nil {
			return nil, fmt.Errorf("parse shared cluster secret update time: %w", errors.Join(err, rows.Close()))
		}
		versions[name] = clusterSecretVersion{version: version, updatedAt: parsed}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate shared cluster secret versions: %w", errors.Join(err, rows.Close()))
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close shared cluster secret version rows: %w", err)
	}
	return versions, nil
}

func parseClusterSecretTimestamp(value string) (time.Time, error) {
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.999999999 -0700 MST",
		"2006-01-02 15:04:05.999999999-07:00",
		"2006-01-02 15:04:05.999999999-07",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
	} {
		if parsed, err := time.Parse(layout, strings.TrimSpace(value)); err == nil {
			return parsed.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid timestamp %q", value)
}

func (s *ClusterService) logSecretDrift(nodeID, secret string, delta int64) {
	key := nodeID + ":" + secret
	s.driftMu.Lock()
	if s.lastDrift == nil {
		s.lastDrift = make(map[string]int64)
	}
	if s.lastDrift[key] == delta {
		s.driftMu.Unlock()
		return
	}
	s.lastDrift[key] = delta
	s.driftMu.Unlock()
	log.Printf("cluster.secret_version_drift node=%q secret=%q version_delta=%d", nodeID, secret, delta)
}

func (s *ClusterService) clearSecretDrift(nodeID, secret string) {
	s.driftMu.Lock()
	delete(s.lastDrift, nodeID+":"+secret)
	s.driftMu.Unlock()
}

// ListNodes returns node health records ordered by node id.
func (s *ClusterService) ListNodes(ctx context.Context) ([]ClusterNode, error) {
	if s == nil || s.store == nil || s.store.ServerDB == nil {
		return nil, fmt.Errorf("cluster store unavailable")
	}
	if err := s.RefreshNodeStates(ctx); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := s.store.ServerDB.QueryContext(ctx, `SELECT id,display_name,public_url,hostname,ip_address,version,commit_hash,status,joined_at,last_heartbeat,uptime_seconds,system_info FROM srv_nodes ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list cluster nodes: %w", err)
	}
	nodes := make([]ClusterNode, 0)
	for rows.Next() {
		var node ClusterNode
		if err := rows.Scan(&node.ID, &node.DisplayName, &node.PublicURL, &node.Hostname, &node.IPAddress, &node.Version, &node.CommitHash, &node.Status, &node.JoinedAt, &node.LastHeartbeat, &node.UptimeSeconds, &node.SystemInfo); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		nodes = append(nodes, node)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close cluster node rows: %w", err)
	}
	return nodes, nil
}

// PrunedClusterNode records the public-safe facts attached to an automatic
// stale-node removal audit event.
type PrunedClusterNode struct {
	ID            string    `json:"node_id"`
	LastHeartbeat time.Time `json:"last_heartbeat"`
	Threshold     string    `json:"threshold"`
}

// PruneStaleNodes removes nodes that have missed the shared heartbeat
// threshold. The current primary and a node that refreshed its heartbeat
// after candidate selection are never removed.
func (s *ClusterService) PruneStaleNodes(ctx context.Context, threshold time.Duration, audit *AuditService) ([]PrunedClusterNode, error) {
	if s == nil || s.store == nil || s.store.ServerDB == nil {
		return nil, errors.New("cluster store unavailable")
	}
	if threshold <= 0 || !s.store.ClusterEnabled() {
		return []PrunedClusterNode{}, nil
	}
	if audit == nil {
		return nil, errors.New("cluster pruning audit service unavailable")
	}
	localID := s.LocalIdentity().ID
	if localID == "" {
		localID = ClusterNodeID()
	}
	primary, err := s.IsPrimary(ctx, localID)
	if err != nil {
		return nil, fmt.Errorf("verify cluster pruning primary: %w", err)
	}
	if !primary {
		return []PrunedClusterNode{}, nil
	}
	cutoff := time.Now().UTC().Add(-threshold)
	rows, err := s.store.ServerDB.QueryContext(ctx, `SELECT id,last_heartbeat FROM srv_nodes WHERE last_heartbeat < ? ORDER BY id`, cutoff)
	if err != nil {
		return nil, fmt.Errorf("list stale cluster nodes: %w", err)
	}
	type candidate struct {
		id            string
		lastHeartbeat time.Time
	}
	var candidates []candidate
	for rows.Next() {
		var item candidate
		if err := rows.Scan(&item.id, &item.lastHeartbeat); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		candidates = append(candidates, item)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close stale cluster nodes: %w", err)
	}
	removed := make([]PrunedClusterNode, 0, len(candidates))
	for _, item := range candidates {
		pruned := false
		err := s.store.WriteServer(ctx, func(tx *sql.Tx) error {
			var currentPrimary string
			if err := tx.QueryRowContext(ctx, `SELECT value FROM srv_cluster_state WHERE key='primary_node_id' AND node_id=''`).Scan(&currentPrimary); err != nil {
				return fmt.Errorf("recheck cluster primary before pruning: %w", err)
			}
			if currentPrimary != localID || item.id == currentPrimary {
				return nil
			}
			versions, err := readNodeAppSecretVersions(ctx, tx, item.id)
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			if err != nil {
				return fmt.Errorf("read pruned node secret versions: %w", err)
			}
			result, err := tx.ExecContext(ctx, `DELETE FROM srv_nodes WHERE id=? AND last_heartbeat=? AND last_heartbeat < ?`, item.id, item.lastHeartbeat, cutoff)
			if err != nil {
				return fmt.Errorf("remove stale cluster node: %w", err)
			}
			affected, err := result.RowsAffected()
			if err != nil {
				return fmt.Errorf("check stale cluster node removal: %w", err)
			}
			if affected != 1 {
				return nil
			}
			if err := recordNodeAppSecretRevocations(ctx, tx, item.id, versions); err != nil {
				return fmt.Errorf("record pruned node secret versions: %w", err)
			}
			entry := PrunedClusterNode{ID: item.id, LastHeartbeat: item.lastHeartbeat.UTC(), Threshold: threshold.String()}
			details, err := json.Marshal(entry)
			if err != nil {
				return fmt.Errorf("encode pruned node audit details: %w", err)
			}
			if err := audit.RecordEventTx(ctx, tx, nil, "system", "cluster.node_pruned", "cluster_node:"+item.id, string(details), "", ""); err != nil {
				return fmt.Errorf("audit pruned cluster node: %w", err)
			}
			pruned = true
			return nil
		})
		if err != nil {
			return removed, err
		}
		if pruned {
			removed = append(removed, PrunedClusterNode{ID: item.id, LastHeartbeat: item.lastHeartbeat.UTC(), Threshold: threshold.String()})
		}
	}
	return removed, nil
}

func (s *ClusterService) GetNode(ctx context.Context, nodeID string) (ClusterNode, error) {
	nodes, err := s.ListNodes(ctx)
	if err != nil {
		return ClusterNode{}, err
	}
	for _, node := range nodes {
		if node.ID == nodeID {
			return node, nil
		}
	}
	return ClusterNode{}, ErrClusterNodeNotFound
}

// IsPrimary reports whether this node is the lowest-ID healthy cluster node.
// Standalone deployments have no election and are always primary.
func (s *ClusterService) IsPrimary(ctx context.Context, nodeID string) (bool, error) {
	if s == nil || s.store == nil || s.store.ServerDB == nil || !s.store.ClusterEnabled() {
		return true, nil
	}
	if err := s.RefreshNodeStates(ctx); err != nil {
		return false, err
	}
	primaryID, err := s.primaryNodeID(ctx)
	if err != nil {
		return false, err
	}
	return primaryID != "" && primaryID == nodeID, nil
}

func (s *ClusterService) primaryNodeID(ctx context.Context) (string, error) {
	var current string
	err := s.store.ServerDB.QueryRowContext(ctx, `SELECT value FROM srv_cluster_state WHERE key='primary_node_id' AND node_id=''`).Scan(&current)
	if err != nil && err != sql.ErrNoRows {
		return "", fmt.Errorf("read cluster primary: %w", err)
	}
	if current != "" {
		var status string
		lookupErr := s.store.ServerDB.QueryRowContext(ctx, `SELECT status FROM srv_nodes WHERE id=?`, current).Scan(&status)
		if lookupErr == nil && status == "healthy" {
			return current, nil
		}
		if lookupErr != nil && lookupErr != sql.ErrNoRows {
			return "", fmt.Errorf("check cluster primary health: %w", lookupErr)
		}
	}
	var primaryID string
	err = s.store.ServerDB.QueryRowContext(ctx, `SELECT id FROM srv_nodes WHERE status='healthy' ORDER BY id LIMIT 1`).Scan(&primaryID)
	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("elect cluster primary: %w", err)
	}
	now := time.Now().UTC()
	if current == "" {
		if s.store.DriverName() == "mysql" || s.store.DriverName() == "mariadb" {
			_, err = s.store.ServerDB.ExecContext(ctx, `INSERT INTO srv_cluster_state(key,node_id,value,updated_at) VALUES('primary_node_id','',?,?) ON DUPLICATE KEY UPDATE key=key`, primaryID, now)
		} else {
			_, err = s.store.ServerDB.ExecContext(ctx, `INSERT INTO srv_cluster_state(key,node_id,value,updated_at) VALUES('primary_node_id','',?,?) ON CONFLICT(key,node_id) DO NOTHING`, primaryID, now)
		}
	} else {
		result, updateErr := s.store.ServerDB.ExecContext(ctx, `UPDATE srv_cluster_state SET value=?,updated_at=? WHERE key='primary_node_id' AND node_id='' AND value=?`, primaryID, now, current)
		err = updateErr
		if err == nil {
			changed, rowsErr := result.RowsAffected()
			if rowsErr == nil && changed == 1 {
				return primaryID, nil
			}
		}
	}
	if err != nil {
		return "", fmt.Errorf("save cluster primary: %w", err)
	}
	err = s.store.ServerDB.QueryRowContext(ctx, `SELECT value FROM srv_cluster_state WHERE key='primary_node_id' AND node_id=''`).Scan(&current)
	if err != nil {
		return "", fmt.Errorf("read elected cluster primary: %w", err)
	}
	return current, nil
}

// NewClusterService creates a new cluster service.
func NewClusterService(st *store.Store) *ClusterService {
	service := &ClusterService{store: st}
	if st != nil {
		st.SetSecretRotationHealthCheck(service.CheckSecretRotationHealth)
	}
	return service
}

// GenerateJoinToken creates a single-use cluster join token. It returns the
// plaintext exactly once; only the hash and an 8-char display prefix are
// persisted. label and createdBy are for operator bookkeeping only.
func (s *ClusterService) GenerateJoinToken(ctx context.Context, hostname, label, createdBy string) (string, error) {
	plaintext, _, err := s.GenerateJoinTokenRecord(ctx, hostname, label, createdBy)
	return plaintext, err
}

// GenerateJoinTokenRecord creates a join token and returns its safe metadata
// with the one-time plaintext for API responses.
func (s *ClusterService) GenerateJoinTokenRecord(ctx context.Context, hostname, label, createdBy string) (string, JoinTokenRecord, error) {
	hostname, err := ValidateJoinHostname(hostname)
	if err != nil {
		return "", JoinTokenRecord{}, err
	}
	label = strings.TrimSpace(label)
	if len([]rune(label)) > 80 {
		return "", JoinTokenRecord{}, fmt.Errorf("join token label exceeds 80 characters")
	}
	random, err := generateTokenRandom()
	if err != nil {
		return "", JoinTokenRecord{}, fmt.Errorf("failed to generate join token: %w", err)
	}
	plaintext := joinTokenPrefix + random
	tokenHash := hashAPIToken(plaintext)

	now := time.Now().UTC()
	createdOn := s.LocalIdentity().ID
	if createdOn == "" {
		createdOn = ClusterNodeID()
	}
	ctx2, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	id := uuid.New().String()
	expiresAt := now.Add(joinTokenTTL)
	_, err = s.store.ServerDB.ExecContext(ctx2,
		`INSERT INTO srv_cluster_join_tokens
		   (id, token_hash, hostname, label, created_by, created_on, created_at, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		id, tokenHash, hostname, label, createdBy, createdOn, now, expiresAt,
	)
	if err != nil {
		return "", JoinTokenRecord{}, fmt.Errorf("failed to store join token: %w", err)
	}

	return plaintext, JoinTokenRecord{
		ID: id, Hostname: hostname, Label: label, CreatedBy: createdBy,
		CreatedAt: now, ExpiresAt: expiresAt,
	}, nil
}

// ValidateJoinHostname validates and canonicalizes an RFC 1123 host name.
func ValidateJoinHostname(hostname string) (string, error) {
	hostname = strings.ToLower(strings.TrimSpace(hostname))
	if len(hostname) < 1 || len(hostname) > 253 {
		return "", fmt.Errorf("hostname must be 1 to 253 characters")
	}
	for _, label := range strings.Split(hostname, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("hostname must be an RFC 1123 host name")
		}
		for _, r := range label {
			isLowercase := r >= 'a' && r <= 'z'
			isDigit := r >= '0' && r <= '9'
			if !isLowercase && !isDigit && r != '-' {
				return "", fmt.Errorf("hostname must be an RFC 1123 host name")
			}
		}
	}
	return hostname, nil
}

// ValidateAndConsume verifies a presented join token and atomically marks it
// used. The joining node records used_by later, in the same transaction that
// inserts its own node row after connecting to the shared database.
func (s *ClusterService) ValidateAndConsume(ctx context.Context, plaintext, hostname string) error {
	var err error
	hostname, err = ValidateJoinHostname(hostname)
	if err != nil {
		return err
	}
	wantHash := hashAPIToken(plaintext)

	ctx2, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	return s.store.WriteServer(ctx2, func(tx *sql.Tx) error {
		var duplicate int
		if err := tx.QueryRowContext(ctx2, `SELECT 1 FROM srv_nodes WHERE LOWER(hostname)=? LIMIT 1`, hostname).Scan(&duplicate); err == nil {
			return fmt.Errorf("join hostname already registered")
		} else if err != sql.ErrNoRows {
			return fmt.Errorf("failed to check join hostname: %w", err)
		}
		var storedHash, boundHostname string
		var expiresAt time.Time
		var usedAt, lockoutUntil sql.NullTime
		err := tx.QueryRowContext(ctx2, `SELECT token_hash, hostname, expires_at, used_at, lockout_until FROM srv_cluster_join_tokens WHERE token_hash = ?`, wantHash).Scan(&storedHash, &boundHostname, &expiresAt, &usedAt, &lockoutUntil)
		if err == sql.ErrNoRows {
			return fmt.Errorf("invalid join token")
		}
		if err != nil {
			return fmt.Errorf("failed to look up join token: %w", err)
		}
		if subtle.ConstantTimeCompare([]byte(storedHash), []byte(wantHash)) != 1 {
			return fmt.Errorf("invalid join token")
		}
		if !strings.EqualFold(boundHostname, hostname) {
			return fmt.Errorf("invalid join token")
		}
		now := time.Now().UTC()
		if lockoutUntil.Valid && now.Before(lockoutUntil.Time) {
			return fmt.Errorf("join token is locked out")
		}
		if usedAt.Valid {
			return fmt.Errorf("join token already used")
		}
		if now.After(expiresAt) {
			return fmt.Errorf("join token expired")
		}
		res, err := tx.ExecContext(ctx2, `UPDATE srv_cluster_join_tokens SET used_at = ?, lockout_until = ? WHERE token_hash = ? AND used_at IS NULL`, now, now.Add(joinTokenLockout), wantHash)
		if err != nil {
			return fmt.Errorf("failed to consume join token: %w", err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("failed to confirm token consumption: %w", err)
		}
		if affected == 0 {
			return fmt.Errorf("join token already used")
		}
		return nil
	})
}

// ListJoinTokens returns the most recent join tokens for admin display, newest
// first. The plaintext and hash are never included.
func (s *ClusterService) ListJoinTokens(ctx context.Context, limit int) ([]JoinTokenRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	ctx2, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	rows, err := s.store.ServerDB.QueryContext(ctx2,
		`SELECT id, hostname, COALESCE(label,''), COALESCE(created_by,''),
		        created_at, expires_at, used_at, COALESCE(used_by,''), lockout_until
		   FROM srv_cluster_join_tokens
		  ORDER BY created_at DESC LIMIT ?`, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to list join tokens: %w", err)
	}
	var out []JoinTokenRecord
	for rows.Next() {
		var (
			rec          JoinTokenRecord
			usedAt       sql.NullTime
			lockoutUntil sql.NullTime
		)
		if err := rows.Scan(&rec.ID, &rec.Hostname, &rec.Label, &rec.CreatedBy,
			&rec.CreatedAt, &rec.ExpiresAt, &usedAt, &rec.UsedBy, &lockoutUntil); err != nil {
			return nil, fmt.Errorf("failed to scan join token: %w", errors.Join(err, rows.Close()))
		}
		if usedAt.Valid {
			t := usedAt.Time
			rec.UsedAt = &t
		}
		if lockoutUntil.Valid {
			t := lockoutUntil.Time
			rec.LockoutUntil = &t
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to read join tokens: %w", errors.Join(err, rows.Close()))
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close join token rows: %w", err)
	}
	return out, nil
}

// RevokeJoinToken deletes a pending (unused) join token by id. Used tokens are
// retained so their reuse-lockout window keeps defeating replay; revoking one
// therefore only removes tokens that were never redeemed.
func (s *ClusterService) RevokeJoinToken(ctx context.Context, id string) error {
	ctx2, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	res, err := s.store.ServerDB.ExecContext(ctx2,
		`DELETE FROM srv_cluster_join_tokens WHERE id = ? AND used_at IS NULL`, id,
	)
	if err != nil {
		return fmt.Errorf("failed to revoke join token: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to confirm revocation: %w", err)
	}
	if affected == 0 {
		return fmt.Errorf("join token not found or already used")
	}
	return nil
}
