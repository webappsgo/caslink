package service

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	"gopkg.in/yaml.v3"

	"github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/config"
)

// ClusterBootstrapPayload contains the cluster connection and shared secrets delivered to a joining node.
type ClusterBootstrapPayload struct {
	Cluster    ClusterBootstrapIdentity   `json:"cluster"`
	Database   ClusterBootstrapDatabase   `json:"database"`
	Cache      ClusterBootstrapCache      `json:"cache"`
	Encryption ClusterBootstrapEncryption `json:"encryption"`
	Secrets    ClusterBootstrapEncrypted  `json:"secrets"`
	TLSFiles   ClusterBootstrapEncrypted  `json:"tls_files"`
	TokenID    string                     `json:"token_id"`
}

type ClusterBootstrapIdentity struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}
type ClusterBootstrapDatabase struct {
	Driver            string `json:"driver,omitempty"`
	Host              string `json:"host,omitempty"`
	Port              int    `json:"port,omitempty"`
	Name              string `json:"name,omitempty"`
	Username          string `json:"username,omitempty"`
	PasswordEncrypted string `json:"password_encrypted,omitempty"`
	SSLMode           string `json:"sslmode,omitempty"`
	SSLCA             string `json:"ssl_ca,omitempty"`
	SSLCert           string `json:"ssl_cert,omitempty"`
	SSLKey            string `json:"ssl_key,omitempty"`
	URLEncrypted      string `json:"url_encrypted,omitempty"`
}
type ClusterBootstrapCache struct {
	Type              string   `json:"type"`
	Host              string   `json:"host,omitempty"`
	Port              int      `json:"port,omitempty"`
	Username          string   `json:"username,omitempty"`
	PasswordEncrypted string   `json:"password_encrypted,omitempty"`
	DB                int      `json:"db,omitempty"`
	TLS               bool     `json:"tls"`
	TLSSkipVerify     bool     `json:"tls_skip_verify"`
	TLSCA             string   `json:"tls_ca,omitempty"`
	TLSCert           string   `json:"tls_cert,omitempty"`
	TLSKey            string   `json:"tls_key,omitempty"`
	PoolSize          int      `json:"pool_size"`
	MinIdle           int      `json:"min_idle"`
	Timeout           string   `json:"timeout"`
	Prefix            string   `json:"prefix"`
	TTL               string   `json:"ttl"`
	Cluster           bool     `json:"cluster"`
	ClusterNodes      []string `json:"cluster_nodes,omitempty"`
	URLEncrypted      string   `json:"url_encrypted,omitempty"`
}
type ClusterBootstrapEncryption struct {
	KeyEncrypted string `json:"key_encrypted"`
}
type ClusterBootstrapEncrypted struct {
	Encrypted string `json:"encrypted"`
}

// EnsureClusterID returns the persistent cluster ID shared by all nodes.
func (s *ClusterService) EnsureClusterID(ctx context.Context) (string, error) {
	if s == nil || s.store == nil || s.store.ServerDB == nil {
		return "", fmt.Errorf("cluster database unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var id string
	err := s.store.ServerDB.QueryRowContext(ctx, `SELECT value FROM srv_cluster_state WHERE key=? AND node_id=''`, "cluster_id").Scan(&id)
	if err == nil {
		return id, nil
	}
	if err != sql.ErrNoRows {
		return "", fmt.Errorf("read cluster ID: %w", err)
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate cluster ID: %w", err)
	}
	id = "cluster_" + hex.EncodeToString(raw[:])
	if s.store.DriverName() == "mysql" || s.store.DriverName() == "mariadb" {
		_, err = s.store.ServerDB.ExecContext(ctx, `INSERT INTO srv_cluster_state(key,node_id,value,updated_at) VALUES(?,'',?,?) ON DUPLICATE KEY UPDATE key=key`, "cluster_id", id, time.Now().UTC())
	} else {
		_, err = s.store.ServerDB.ExecContext(ctx, `INSERT INTO srv_cluster_state(key,node_id,value,updated_at) VALUES(?,'',?,?) ON CONFLICT(key,node_id) DO NOTHING`, "cluster_id", id, time.Now().UTC())
	}
	if err != nil {
		return "", fmt.Errorf("persist cluster ID: %w", err)
	}
	if err := s.store.ServerDB.QueryRowContext(ctx, `SELECT value FROM srv_cluster_state WHERE key=? AND node_id=''`, "cluster_id").Scan(&id); err != nil {
		return "", fmt.Errorf("reload cluster ID: %w", err)
	}
	return id, nil
}

// BuildBootstrapPayload encrypts every credential, shared key and TLS file.
func (s *ClusterService) BuildBootstrapPayload(ctx context.Context, cfg *config.ServerConfig, configDir, token, hostname string) (ClusterBootstrapPayload, error) {
	var payload ClusterBootstrapPayload
	if cfg == nil || s == nil || s.store == nil || !s.store.ClusterEnabled() || s.store.Cache == nil {
		return payload, fmt.Errorf("cluster database and shared cache are required")
	}
	clusterID, err := s.EnsureClusterID(ctx)
	if err != nil {
		return payload, err
	}
	var tokenID string
	if err := s.store.ServerDB.QueryRowContext(ctx, `SELECT id FROM srv_cluster_join_tokens WHERE token_hash=?`, hashAPIToken(token)).Scan(&tokenID); err != nil {
		return payload, fmt.Errorf("look up join token record: %w", err)
	}
	payload.Cluster = ClusterBootstrapIdentity{ID: clusterID, Name: "Caslink Cluster"}
	payload.TokenID = tokenID
	key := clusterJoinKey(token)
	encrypt := func(field string, value []byte) string {
		return encryptClusterValue(key, value, clusterID, hostname, field)
	}
	db := cfg.Server.Database
	payload.Database = ClusterBootstrapDatabase{Driver: db.Driver, Host: db.Host, Port: db.Port, Name: db.Name, Username: db.Username, SSLMode: db.SSLMode, SSLCA: db.SSLCA, SSLCert: db.SSLCert, SSLKey: db.SSLKey}
	if db.URL != "" {
		payload.Database = ClusterBootstrapDatabase{URLEncrypted: encrypt("database.url_encrypted", []byte(db.URL))}
	} else if db.Password != "" {
		payload.Database.PasswordEncrypted = encrypt("database.password_encrypted", []byte(db.Password))
	}
	if db.URL != "" && payload.Database.URLEncrypted == "" || db.Password != "" && payload.Database.PasswordEncrypted == "" {
		return payload, fmt.Errorf("encrypt database connection credentials")
	}
	cache := cfg.Server.Cache
	payload.Cache = ClusterBootstrapCache{Type: cache.Type, Host: cache.Host, Port: cache.Port, Username: cache.Username, DB: cache.DB, TLS: cache.TLS, TLSSkipVerify: cache.TLSSkipVerify, TLSCA: cache.TLSCA, TLSCert: cache.TLSCert, TLSKey: cache.TLSKey, PoolSize: cache.PoolSize, MinIdle: cache.MinIdle, Timeout: cache.Timeout, Prefix: cache.Prefix, TTL: cache.TTL, Cluster: cache.Cluster, ClusterNodes: append([]string(nil), cache.ClusterNodes...)}
	if cache.URL != "" {
		payload.Cache = ClusterBootstrapCache{Type: cache.Type, PoolSize: cache.PoolSize, MinIdle: cache.MinIdle, Timeout: cache.Timeout, Prefix: cache.Prefix, TTL: cache.TTL, Cluster: cache.Cluster, ClusterNodes: append([]string(nil), cache.ClusterNodes...), URLEncrypted: encrypt("cache.url_encrypted", []byte(cache.URL))}
	} else if cache.Password != "" {
		payload.Cache.PasswordEncrypted = encrypt("cache.password_encrypted", []byte(cache.Password))
	}
	if cache.URL != "" && payload.Cache.URLEncrypted == "" || cache.Password != "" && payload.Cache.PasswordEncrypted == "" {
		return payload, fmt.Errorf("encrypt cache connection credentials")
	}
	payload.Encryption.KeyEncrypted = encrypt("encryption.key_encrypted", []byte(cfg.Server.Security.RuntimeEncryptionKey()))
	secrets, err := s.sharedSecrets(ctx, cfg.Server.Security.RuntimeEncryptionKey())
	if err != nil {
		return payload, err
	}
	setBootstrapSecret(secrets, "server.security.encryption_key_version", cfg.Server.Security.RuntimeEncryptionKeyVersion())
	appSecrets, err := s.sharedAppSecrets(ctx)
	if err != nil {
		return payload, err
	}
	secrets["app_secrets"] = appSecrets
	encodedSecrets, err := json.Marshal(secrets)
	if err != nil {
		return payload, err
	}
	payload.Secrets.Encrypted = encrypt("secrets.encrypted", encodedSecrets)
	tlsFiles, err := collectConnectionTLSFiles(configDir, db, cache)
	if err != nil {
		return payload, err
	}
	encodedTLS, err := json.Marshal(tlsFiles)
	if err != nil {
		return payload, err
	}
	payload.TLSFiles.Encrypted = encrypt("tls_files.encrypted", encodedTLS)
	if payload.Encryption.KeyEncrypted == "" || payload.Secrets.Encrypted == "" || payload.TLSFiles.Encrypted == "" {
		return payload, fmt.Errorf("encrypt cluster bootstrap payload")
	}
	return payload, nil
}

func setBootstrapSecret(root map[string]any, dotted string, value any) {
	parts := strings.Split(dotted, ".")
	current := root
	for _, part := range parts[:len(parts)-1] {
		next, ok := current[part].(map[string]any)
		if !ok {
			next = map[string]any{}
			current[part] = next
		}
		current = next
	}
	current[parts[len(parts)-1]] = value
}

// RegisterJoinedNode writes the joining node and binds the previously consumed
// join-token row to that node in one shared-database transaction.
func (s *ClusterService) RegisterJoinedNode(ctx context.Context, tokenID string, identity NodeIdentity, hostname, ip, version, commit, systemInfo string) error {
	if s == nil || s.store == nil || s.store.ServerDB == nil {
		return fmt.Errorf("cluster database unavailable")
	}
	canonicalHostname, err := ValidateJoinHostname(hostname)
	if err != nil || !ValidNodeIdentityID(identity.ID) || strings.TrimSpace(identity.DisplayName) == "" || len([]rune(identity.DisplayName)) > 80 || tokenID == "" {
		return ErrInvalidNodeIdentity
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return s.store.WriteServer(ctx, func(tx *sql.Tx) error {
		var usedAt sql.NullTime
		var usedBy sql.NullString
		if err := tx.QueryRowContext(ctx, `SELECT used_at,used_by FROM srv_cluster_join_tokens WHERE id=?`, tokenID).Scan(&usedAt, &usedBy); err != nil {
			if err == sql.ErrNoRows {
				return fmt.Errorf("join token record does not exist")
			}
			return fmt.Errorf("look up consumed join token: %w", err)
		}
		if !usedAt.Valid || usedBy.Valid && strings.TrimSpace(usedBy.String) != "" {
			return fmt.Errorf("join token is not awaiting node registration")
		}
		var duplicate int
		identityErr := tx.QueryRowContext(ctx, `SELECT 1 FROM srv_nodes WHERE id=? OR LOWER(hostname)=LOWER(?) LIMIT 1`, identity.ID, canonicalHostname).Scan(&duplicate)
		if identityErr == nil {
			return ErrClusterNodeExists
		}
		if identityErr != sql.ErrNoRows {
			return fmt.Errorf("check cluster node identity: %w", identityErr)
		}
		now := time.Now().UTC()
		_, err = tx.ExecContext(ctx, `INSERT INTO srv_nodes(id,display_name,public_url,hostname,ip_address,version,commit_hash,status,joined_at,last_heartbeat,uptime_seconds,system_info) VALUES(?,?,?,?,?,?,?,'healthy',?,?,?,?)`, identity.ID, identity.DisplayName, identity.PublicURL, canonicalHostname, ip, version, commit, now, now, 0, systemInfo)
		if err != nil {
			return fmt.Errorf("register cluster node: %w", err)
		}
		result, err := tx.ExecContext(ctx, `UPDATE srv_cluster_join_tokens SET used_by=? WHERE id=? AND used_at IS NOT NULL AND used_by IS NULL`, identity.ID, tokenID)
		if err != nil {
			return fmt.Errorf("record joining node on token: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil || changed != 1 {
			return fmt.Errorf("join token registration state changed")
		}
		return nil
	})
}

// RemoveSelf removes this node's shared heartbeat record before it returns to standalone mode.
func (s *ClusterService) RemoveSelf(ctx context.Context, nodeID string) error {
	if s == nil || s.store == nil || s.store.ServerDB == nil || strings.TrimSpace(nodeID) == "" {
		return fmt.Errorf("cluster store or node identity unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return s.store.WriteServer(ctx, func(tx *sql.Tx) error {
		versions, err := readNodeAppSecretVersions(ctx, tx, nodeID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read removed node secret versions: %w", err)
		}
		if err := recordNodeAppSecretRevocations(ctx, tx, nodeID, versions); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM srv_nodes WHERE id=?`, nodeID); err != nil {
			return fmt.Errorf("remove this node from cluster: %w", err)
		}
		return nil
	})
}

type nodeAppSecretVersion struct {
	name    string
	version int64
}

func readNodeAppSecretVersions(ctx context.Context, tx *sql.Tx, nodeID string) ([]nodeAppSecretVersion, error) {
	var installation, cookie, csrf int64
	if err := tx.QueryRowContext(ctx, `SELECT installation_secret_version,cookie_signing_key_version,csrf_token_secret_version FROM srv_nodes WHERE id=?`, nodeID).Scan(&installation, &cookie, &csrf); err != nil {
		return nil, err
	}
	versions := make([]nodeAppSecretVersion, 0, 3)
	for _, item := range []nodeAppSecretVersion{
		{name: "installation_secret", version: installation},
		{name: "cookie_signing_key", version: cookie},
		{name: "csrf_token_secret", version: csrf},
	} {
		if item.version > 0 {
			versions = append(versions, item)
		}
	}
	return versions, nil
}

func recordNodeAppSecretRevocations(ctx context.Context, tx *sql.Tx, nodeID string, versions []nodeAppSecretVersion) error {
	now := time.Now().UTC()
	for _, item := range versions {
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_secret_revocations(name,version,node_id,revoked_at) VALUES(?,?,?,?)`, item.name, item.version, nodeID, now); err != nil {
			return fmt.Errorf("record removed node secret version %s: %w", item.name, err)
		}
	}
	return nil
}

func (s *ClusterService) sharedSecrets(ctx context.Context, encryptionKey string) (map[string]any, error) {
	if s == nil || s.store == nil {
		return nil, fmt.Errorf("cluster secret store is unavailable")
	}
	key, err := crypto.DecodeKey(encryptionKey)
	if err != nil {
		return nil, fmt.Errorf("decode cluster encryption key: %w", err)
	}
	rows, err := s.store.ListClusterSecrets(ctx)
	if err != nil {
		return nil, fmt.Errorf("read shared cluster secrets: %w", err)
	}
	out := make(map[string]any, len(rows))
	for _, row := range rows {
		if row.Key == "server.security.encryption_key" {
			continue
		}
		value, err := config.DecryptSecretValue(key, row.ValueEnc)
		if err != nil {
			return nil, fmt.Errorf("decrypt shared cluster secret %s: %w", row.Key, err)
		}
		var decoded any
		if err := yaml.Unmarshal([]byte(value), &decoded); err != nil {
			return nil, fmt.Errorf("decode shared cluster secret %s: %w", row.Key, err)
		}
		setBootstrapSecret(out, row.Key, decoded)
	}
	return out, nil
}

func (s *ClusterService) sharedAppSecrets(ctx context.Context) (map[string]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := s.store.ServerDB.QueryContext(ctx, `SELECT name,value FROM app_secrets ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("read shared generated secrets: %w", err)
	}
	out := map[string]string{}
	for rows.Next() {
		var name, value string
		if err := rows.Scan(&name, &value); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		out[name] = value
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close shared secret rows: %w", err)
	}
	return out, nil
}

func collectConnectionTLSFiles(configDir string, db config.DatabaseConfig, cache config.CacheConfig) (map[string]string, error) {
	paths := []string{db.SSLCA, db.SSLCert, db.SSLKey, cache.TLSCA, cache.TLSCert, cache.TLSKey}
	files := map[string]string{}
	for _, name := range paths {
		if name == "" {
			continue
		}
		path := name
		if !filepath.IsAbs(path) {
			path = filepath.Join(configDir, "ssl", path)
		}
		root, err := filepath.EvalSymlinks(filepath.Join(configDir, "ssl"))
		if err != nil {
			return nil, fmt.Errorf("resolve connection TLS directory: %w", err)
		}
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			return nil, fmt.Errorf("resolve connection TLS file: %w", err)
		}
		rel, err := filepath.Rel(root, resolved)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil, fmt.Errorf("connection TLS file must stay inside config ssl directory")
		}
		if _, exists := files[rel]; exists {
			continue
		}
		content, err := os.ReadFile(resolved)
		if err != nil {
			return nil, fmt.Errorf("read connection TLS file: %w", err)
		}
		files[rel] = base64.StdEncoding.EncodeToString(content)
	}
	return files, nil
}

func clusterJoinKey(token string) []byte {
	salt := sha256.Sum256([]byte("cluster_join_" + token))
	return argon2.IDKey([]byte(token), salt[:16], 3, 64*1024, 4, 32)
}

const clusterBootstrapWireVersion byte = 1

func clusterBootstrapAAD(clusterID, hostname, field string) []byte {
	return []byte("cluster_join_v1|" + clusterID + "|" + hostname + "|" + field)
}

func encryptClusterValue(key, plaintext []byte, clusterID, hostname, field string) string {
	block, err := aes.NewCipher(key)
	if err != nil {
		return ""
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return ""
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return ""
	}
	sealed := gcm.Seal(nil, nonce, plaintext, clusterBootstrapAAD(clusterID, hostname, field))
	wire := make([]byte, 1+len(nonce)+len(sealed))
	wire[0] = clusterBootstrapWireVersion
	copy(wire[1:], nonce)
	copy(wire[1+len(nonce):], sealed)
	return base64.StdEncoding.EncodeToString(wire)
}

// DecryptClusterValue reverses the token-derived AES-GCM bootstrap envelope.
func DecryptClusterValue(token, encoded, clusterID, hostname, field string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode cluster bootstrap value")
	}
	block, err := aes.NewCipher(clusterJoinKey(token))
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < 1+gcm.NonceSize()+gcm.Overhead() || raw[0] != clusterBootstrapWireVersion {
		return nil, fmt.Errorf("cluster bootstrap value is truncated")
	}
	nonce := raw[1 : 1+gcm.NonceSize()]
	ciphertext := raw[1+gcm.NonceSize():]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, clusterBootstrapAAD(clusterID, hostname, field))
	if err != nil {
		return nil, fmt.Errorf("decrypt cluster bootstrap value")
	}
	return plaintext, nil
}
