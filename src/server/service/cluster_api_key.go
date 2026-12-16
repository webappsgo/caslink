package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

const clusterAPIKeyStateName = "cluster.api_key_hash"

var ErrInvalidClusterAPIKey = errors.New("invalid cluster API key")

type AutomatedClusterIdentity struct {
	InstanceID string  `json:"instance_id"`
	NodeID     string  `json:"node_id"`
	ClusterID  *string `json:"cluster_id"`
	Role       string  `json:"role"`
	PrimaryURL string  `json:"primary_url"`
	JoinURL    string  `json:"join_url"`
}

// SetClusterAPIKey replaces the shared cluster key with its SHA-256 hash.
func (s *ClusterService) SetClusterAPIKey(ctx context.Context, value string) error {
	if !validClusterAPIKey(value) {
		return ErrInvalidClusterAPIKey
	}
	if s == nil || s.store == nil || s.store.ServerDB == nil {
		return errors.New("cluster store unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	hash := sha256.Sum256([]byte(value))
	encoded := hex.EncodeToString(hash[:])
	now := time.Now().UTC()
	var err error
	if s.store.DriverName() == "mysql" || s.store.DriverName() == "mariadb" {
		_, err = s.store.ServerDB.ExecContext(ctx, `INSERT INTO srv_cluster_state(key,node_id,value,updated_at) VALUES(?,?,?,?) ON DUPLICATE KEY UPDATE value=VALUES(value),updated_at=VALUES(updated_at)`, clusterAPIKeyStateName, "", encoded, now)
	} else {
		_, err = s.store.ServerDB.ExecContext(ctx, `INSERT INTO srv_cluster_state(key,node_id,value,updated_at) VALUES(?,?,?,?) ON CONFLICT(key,node_id) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`, clusterAPIKeyStateName, "", encoded, now)
	}
	if err != nil {
		return fmt.Errorf("store cluster API key hash: %w", err)
	}
	return nil
}

// InitializeClusterAPIKey stores the first configured key without replacing
// an existing cluster key. It reports whether this call created the hash.
func (s *ClusterService) InitializeClusterAPIKey(ctx context.Context, value string) (bool, error) {
	if !validClusterAPIKey(value) {
		return false, ErrInvalidClusterAPIKey
	}
	if s == nil || s.store == nil || s.store.ServerDB == nil {
		return false, errors.New("cluster store unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	hash := sha256.Sum256([]byte(value))
	encoded := hex.EncodeToString(hash[:])
	now := time.Now().UTC()
	var result sql.Result
	var err error
	if s.store.DriverName() == "mysql" || s.store.DriverName() == "mariadb" {
		result, err = s.store.ServerDB.ExecContext(ctx, `INSERT INTO srv_cluster_state(key,node_id,value,updated_at) VALUES(?,?,?,?) ON DUPLICATE KEY UPDATE key=key`, clusterAPIKeyStateName, "", encoded, now)
	} else {
		result, err = s.store.ServerDB.ExecContext(ctx, `INSERT INTO srv_cluster_state(key,node_id,value,updated_at) VALUES(?,?,?,?) ON CONFLICT(key,node_id) DO NOTHING`, clusterAPIKeyStateName, "", encoded, now)
	}
	if err != nil {
		return false, fmt.Errorf("initialize cluster API key hash: %w", err)
	}
	created, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("check cluster API key initialization: %w", err)
	}
	return created == 1, nil
}

// ClusterAPIKeyConfigured reports whether the shared cluster key has a hash.
func (s *ClusterService) ClusterAPIKeyConfigured(ctx context.Context) (bool, error) {
	if s == nil || s.store == nil || s.store.ServerDB == nil {
		return false, errors.New("cluster store unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var exists int
	err := s.store.ServerDB.QueryRowContext(ctx, `SELECT 1 FROM srv_cluster_state WHERE key=? AND node_id=?`, clusterAPIKeyStateName, "").Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read cluster API key state: %w", err)
	}
	return true, nil
}

// RemoveClusterAPIKey removes the shared key without changing joined nodes.
func (s *ClusterService) RemoveClusterAPIKey(ctx context.Context) error {
	if s == nil || s.store == nil || s.store.ServerDB == nil {
		return errors.New("cluster store unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := s.store.ServerDB.ExecContext(ctx, `DELETE FROM srv_cluster_state WHERE key=? AND node_id=?`, clusterAPIKeyStateName, ""); err != nil {
		return fmt.Errorf("remove cluster API key: %w", err)
	}
	return nil
}

// ValidateClusterAPIKey compares a presented key to the stored hash in
// constant time. Missing and invalid keys have the same result.
func (s *ClusterService) ValidateClusterAPIKey(ctx context.Context, value string) bool {
	if s == nil || s.store == nil || s.store.ServerDB == nil || !validClusterAPIKey(value) {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var stored string
	if err := s.store.ServerDB.QueryRowContext(ctx, `SELECT value FROM srv_cluster_state WHERE key=? AND node_id=?`, clusterAPIKeyStateName, "").Scan(&stored); err != nil {
		return false
	}
	supplied := sha256.Sum256([]byte(value))
	encoded := hex.EncodeToString(supplied[:])
	return len(stored) == len(encoded) && subtle.ConstantTimeCompare([]byte(stored), []byte(encoded)) == 1
}

// AutomatedIdentity returns this process identity for the cluster bootstrap
// handshake without creating or mutating cluster state.
func (s *ClusterService) AutomatedIdentity(ctx context.Context, apiBasePath, adminPath string) (AutomatedClusterIdentity, error) {
	var result AutomatedClusterIdentity
	if s == nil || s.store == nil || s.store.ServerDB == nil {
		return result, errors.New("cluster store unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	instanceID, err := s.instanceID()
	if err != nil {
		return result, err
	}
	result.InstanceID = instanceID
	identity := s.LocalIdentity()
	result.NodeID = identity.ID
	result.Role = "standalone"
	var clusterID string
	err = s.store.ServerDB.QueryRowContext(ctx, `SELECT value FROM srv_cluster_state WHERE key=? AND node_id=''`, "cluster_id").Scan(&clusterID)
	if errors.Is(err, sql.ErrNoRows) {
		return result, nil
	}
	if err != nil {
		return result, fmt.Errorf("read cluster identity: %w", err)
	}
	result.ClusterID = &clusterID
	var primaryID string
	err = s.store.ServerDB.QueryRowContext(ctx, `SELECT value FROM srv_cluster_state WHERE key=? AND node_id=''`, "primary_node_id").Scan(&primaryID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return result, err
	}
	if primaryID == "" {
		primaryID = identity.ID
	}
	if primaryID == identity.ID {
		result.Role = "primary"
		result.PrimaryURL = identity.PublicURL
	} else {
		result.Role = "member"
		if err := s.store.ServerDB.QueryRowContext(ctx, `SELECT public_url FROM srv_nodes WHERE id=?`, primaryID).Scan(&result.PrimaryURL); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return result, fmt.Errorf("read primary node URL: %w", err)
		}
	}
	if result.Role == "primary" && result.PrimaryURL != "" {
		result.JoinURL = strings.TrimRight(result.PrimaryURL, "/") + "/" + strings.Trim(apiBasePath, "/") + "/server/" + strings.Trim(adminPath, "/") + "/nodes/join"
	}
	return result, nil
}

func (s *ClusterService) instanceID() (string, error) {
	if s == nil {
		return "", errors.New("cluster service unavailable")
	}
	s.driftMu.Lock()
	defer s.driftMu.Unlock()
	if s.instanceIDValue == "" {
		var raw [16]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return "", fmt.Errorf("generate process instance ID: %w", err)
		}
		s.instanceIDValue = hex.EncodeToString(raw[:])
	}
	return s.instanceIDValue, nil
}

func validClusterAPIKey(value string) bool {
	if len(value) < 64 || len(value) > 512 {
		return false
	}
	for _, char := range value {
		if char < '!' || char > '~' {
			return false
		}
	}
	return true
}

// ValidClusterAPIKeyFormat reports whether a key meets the documented
// printable-ASCII length requirements.
func ValidClusterAPIKeyFormat(value string) bool { return validClusterAPIKey(value) }
