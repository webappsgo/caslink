package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/store"
)

const setupRecoveryMarkerKey = "recovery.marker"
const setupRecoveryClaimKey = "recovery.claim"

type clusterSetupRecoveryValue struct {
	Scope           string `json:"scope"`
	Hash            string `json:"hash"`
	ReplacesRestore bool   `json:"replaces_restore"`
}

type clusterSetupRecoveryClaim struct {
	RequestID string `json:"request_id"`
	ClaimedAt int64  `json:"claimed_at"`
}

// SetupRecoveryMarker reads the cluster-wide primary-admin recovery marker.
func (s *ClusterService) SetupRecoveryMarker(ctx context.Context) (config.SetupRecoveryMarker, bool, error) {
	if s == nil || s.store == nil {
		return config.SetupRecoveryMarker{}, false, errors.New("cluster store is unavailable")
	}
	var raw string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	err := s.store.ReadServer(ctx, func(q store.ReadQuerier) error {
		return q.QueryRowContext(queryCtx, `SELECT value FROM srv_cluster_state WHERE key=? AND node_id=''`, setupRecoveryMarkerKey).Scan(&raw)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return config.SetupRecoveryMarker{}, false, nil
	}
	if err != nil {
		return config.SetupRecoveryMarker{}, false, err
	}
	var value clusterSetupRecoveryValue
	if err := json.Unmarshal([]byte(raw), &value); err != nil || (value.Scope != "restore" && value.Scope != "credentials") || len(value.Hash) != sha256.Size*2 {
		return config.SetupRecoveryMarker{}, false, errors.New("cluster recovery marker is malformed")
	}
	if _, err := hex.DecodeString(value.Hash); err != nil {
		return config.SetupRecoveryMarker{}, false, errors.New("cluster recovery marker hash is malformed")
	}
	return config.SetupRecoveryMarker{Scope: value.Scope, Hash: value.Hash, ReplacesRestore: value.ReplacesRestore}, true, nil
}

// SetSetupRecoveryMarker atomically replaces the global recovery marker.
func (s *ClusterService) SetSetupRecoveryMarker(ctx context.Context, marker config.SetupRecoveryMarker) error {
	if s == nil || s.store == nil || (marker.Scope != "restore" && marker.Scope != "credentials") || len(marker.Hash) != sha256.Size*2 {
		return errors.New("invalid cluster recovery marker")
	}
	if _, err := hex.DecodeString(marker.Hash); err != nil {
		return errors.New("invalid cluster recovery marker hash")
	}
	encoded, err := json.Marshal(clusterSetupRecoveryValue{Scope: marker.Scope, Hash: marker.Hash, ReplacesRestore: marker.ReplacesRestore})
	if err != nil {
		return err
	}
	return s.store.WriteServer(ctx, func(tx *sql.Tx) error {
		var existing string
		err := tx.QueryRowContext(ctx, `SELECT value FROM srv_cluster_state WHERE key=? AND node_id=''`, setupRecoveryMarkerKey).Scan(&existing)
		if errors.Is(err, sql.ErrNoRows) {
			_, err = tx.ExecContext(ctx, `INSERT INTO srv_cluster_state(key,node_id,value,updated_at) VALUES(?,'',?,?)`, setupRecoveryMarkerKey, string(encoded), time.Now().UTC())
			return err
		}
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE srv_cluster_state SET value=?,updated_at=? WHERE key=? AND node_id=''`, string(encoded), time.Now().UTC(), setupRecoveryMarkerKey)
		return err
	})
}

// RotateSetupRecoveryToken replaces the shared token hash and preserves scope lineage.
func (s *ClusterService) RotateSetupRecoveryToken(ctx context.Context) (string, error) {
	marker, pending, err := s.SetupRecoveryMarker(ctx)
	if err != nil {
		return "", err
	}
	if !pending {
		return "", errors.New("no cluster recovery marker")
	}
	token, err := newSetupRecoveryToken()
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(token))
	marker.Hash = hex.EncodeToString(digest[:])
	if err := s.SetSetupRecoveryMarker(ctx, marker); err != nil {
		return "", err
	}
	return token, nil
}

// CreateSetupRecoveryToken writes a new shared marker and returns its token once.
func (s *ClusterService) CreateSetupRecoveryToken(ctx context.Context, scope string) (string, error) {
	if scope != "restore" && scope != "credentials" {
		return "", errors.New("invalid setup recovery scope")
	}
	token, err := newSetupRecoveryToken()
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(token))
	marker := config.SetupRecoveryMarker{Scope: scope, Hash: hex.EncodeToString(digest[:])}
	if previous, pending, err := s.SetupRecoveryMarker(ctx); err != nil {
		return "", err
	} else if pending && previous.Scope == "restore" && scope == "credentials" {
		marker.ReplacesRestore = true
	}
	if err := s.SetSetupRecoveryMarker(ctx, marker); err != nil {
		return "", err
	}
	return token, nil
}

func newSetupRecoveryToken() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate setup recovery token: %w", err)
	}
	return hex.EncodeToString(raw), nil
}

// ClaimSetupRecovery serializes recovery across nodes; a successful claim must be released by its owner.
func (s *ClusterService) ClaimSetupRecovery(ctx context.Context) (string, bool, error) {
	if s == nil || s.store == nil {
		return "", false, errors.New("cluster store is unavailable")
	}
	requestBytes := make([]byte, 16)
	if _, err := rand.Read(requestBytes); err != nil {
		return "", false, err
	}
	requestID := hex.EncodeToString(requestBytes)
	claim := clusterSetupRecoveryClaim{RequestID: requestID, ClaimedAt: time.Now().UTC().Unix()}
	encoded, _ := json.Marshal(claim)
	var result sql.Result
	var err error
	if s.store.DriverName() == "mysql" || s.store.DriverName() == "mariadb" {
		result, err = s.store.ServerDB.ExecContext(ctx, `INSERT IGNORE INTO srv_cluster_state(key,node_id,value,updated_at) VALUES(?,'',?,?)`, setupRecoveryClaimKey, string(encoded), time.Now().UTC())
	} else if s.store.DriverName() == "sqlserver" || s.store.DriverName() == "mssql" {
		result, err = s.store.ServerDB.ExecContext(ctx, `INSERT INTO srv_cluster_state(key,node_id,value,updated_at) SELECT ?, '', ?, ? WHERE NOT EXISTS (SELECT 1 FROM srv_cluster_state WITH (UPDLOCK,HOLDLOCK) WHERE key=? AND node_id='')`, setupRecoveryClaimKey, string(encoded), time.Now().UTC(), setupRecoveryClaimKey)
	} else {
		result, err = s.store.ServerDB.ExecContext(ctx, `INSERT INTO srv_cluster_state(key,node_id,value,updated_at) VALUES(?,'',?,?) ON CONFLICT(key,node_id) DO NOTHING`, setupRecoveryClaimKey, string(encoded), time.Now().UTC())
	}
	if err != nil {
		return "", false, err
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return "", false, err
	}
	if inserted == 1 {
		return requestID, true, nil
	}
	err = s.store.WriteServer(ctx, func(tx *sql.Tx) error {
		var raw string
		if queryErr := tx.QueryRowContext(ctx, `SELECT value FROM srv_cluster_state WHERE key=? AND node_id=''`, setupRecoveryClaimKey).Scan(&raw); queryErr != nil {
			if errors.Is(queryErr, sql.ErrNoRows) {
				return sql.ErrNoRows
			}
			return queryErr
		}
		var existing clusterSetupRecoveryClaim
		if json.Unmarshal([]byte(raw), &existing) != nil || existing.RequestID == "" || time.Now().UTC().Unix()-existing.ClaimedAt <= 60 {
			return nil
		}
		result, updateErr := tx.ExecContext(ctx, `UPDATE srv_cluster_state SET value=?,updated_at=? WHERE key=? AND node_id='' AND value=?`, string(encoded), time.Now().UTC(), setupRecoveryClaimKey, raw)
		if updateErr != nil {
			return updateErr
		}
		count, updateErr := result.RowsAffected()
		if updateErr != nil {
			return updateErr
		}
		if count != 1 {
			return nil
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", false, nil
		}
		return "", false, err
	}
	var current string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err = s.store.ServerDB.QueryRowContext(queryCtx, `SELECT value FROM srv_cluster_state WHERE key=? AND node_id=''`, setupRecoveryClaimKey).Scan(&current)
	cancelQuery()
	if err != nil {
		return "", false, err
	}
	var currentClaim clusterSetupRecoveryClaim
	if json.Unmarshal([]byte(current), &currentClaim) != nil || currentClaim.RequestID != requestID {
		return "", false, nil
	}
	return requestID, true, nil
}

// DeleteSetupRecoveryMarker deletes the global marker and its claim after durable completion.
func (s *ClusterService) DeleteSetupRecoveryMarker(ctx context.Context) error {
	if s == nil || s.store == nil {
		return errors.New("cluster store is unavailable")
	}
	return s.store.WriteServer(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM srv_cluster_state WHERE key=? AND node_id=''`, setupRecoveryMarkerKey); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM srv_cluster_state WHERE key=? AND node_id=''`, setupRecoveryClaimKey)
		return err
	})
}

// ReleaseSetupRecoveryClaim removes only the claim owned by requestID.
func (s *ClusterService) ReleaseSetupRecoveryClaim(ctx context.Context, requestID string) error {
	if s == nil || s.store == nil || requestID == "" {
		return errors.New("invalid cluster recovery claim")
	}
	return s.store.WriteServer(ctx, func(tx *sql.Tx) error {
		var raw string
		if err := tx.QueryRowContext(ctx, `SELECT value FROM srv_cluster_state WHERE key=? AND node_id=''`, setupRecoveryClaimKey).Scan(&raw); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}
		var claim clusterSetupRecoveryClaim
		if json.Unmarshal([]byte(raw), &claim) != nil || claim.RequestID != requestID {
			return nil
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM srv_cluster_state WHERE key=? AND node_id='' AND value=?`, setupRecoveryClaimKey, raw)
		return err
	})
}
