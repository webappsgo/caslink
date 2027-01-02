package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	clusterPrimaryStateKey = "cluster.primary"
)

type clusterPrimaryRecord struct {
	NodeID string `json:"node_id"`
	Epoch  int64  `json:"epoch"`
}

func parseClusterPrimary(value string) (clusterPrimaryRecord, error) {
	var record clusterPrimaryRecord
	if err := json.Unmarshal([]byte(value), &record); err != nil {
		return clusterPrimaryRecord{}, errors.New("cluster primary record is invalid")
	}
	if strings.TrimSpace(record.NodeID) == "" || record.Epoch < 1 {
		return clusterPrimaryRecord{}, errors.New("cluster primary record is invalid")
	}
	return record, nil
}

func encodeClusterPrimary(record clusterPrimaryRecord) (string, error) {
	if strings.TrimSpace(record.NodeID) == "" || record.Epoch < 1 {
		return "", errors.New("cluster primary record is invalid")
	}
	data, err := json.Marshal(record)
	if err != nil {
		return "", fmt.Errorf("encode cluster primary record: %w", err)
	}
	return string(data), nil
}

func (s *ClusterService) loadClusterPrimary(ctx context.Context) (clusterPrimaryRecord, string, bool, error) {
	var record clusterPrimaryRecord
	var value string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	err := s.store.ServerDB.QueryRowContext(queryCtx, `SELECT value FROM srv_cluster_state WHERE key=? AND node_id=''`, clusterPrimaryStateKey).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return clusterPrimaryRecord{}, "", false, nil
	}
	if err != nil {
		return clusterPrimaryRecord{}, "", false, fmt.Errorf("read cluster primary record: %w", err)
	}
	record, err = parseClusterPrimary(value)
	if err != nil {
		return clusterPrimaryRecord{}, "", false, err
	}
	return record, value, true, nil
}

func (s *ClusterService) primaryNodeID(ctx context.Context) (string, error) {
	record, _, exists, err := s.loadClusterPrimary(ctx)
	if err != nil {
		return "", err
	}
	if exists {
		var status string
		queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
		err := s.store.ServerDB.QueryRowContext(queryCtx, `SELECT status FROM srv_nodes WHERE id=?`, record.NodeID).Scan(&status)
		cancelQuery()
		if err == nil && status == "healthy" {
			return record.NodeID, nil
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return "", fmt.Errorf("check cluster primary health: %w", err)
		}
	}
	return s.lowestHealthyNodeID(ctx)
}

func (s *ClusterService) PrimaryNodeID(ctx context.Context) (string, error) {
	return s.primaryNodeID(ctx)
}

func (s *ClusterService) lowestHealthyNodeID(ctx context.Context) (string, error) {
	var nodeID string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.ServerDB.QueryRowContext(queryCtx, `SELECT id FROM srv_nodes WHERE status='healthy' ORDER BY id LIMIT 1`).Scan(&nodeID)
	cancelQuery()
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("find lowest healthy cluster node: %w", err)
	}
	return nodeID, nil
}

func (s *ClusterService) compareAndSetClusterPrimary(ctx context.Context, oldValue string, exists bool, next clusterPrimaryRecord) (bool, error) {
	encoded, err := encodeClusterPrimary(next)
	if err != nil {
		return false, err
	}
	updated := false
	err = s.store.WriteServer(ctx, func(tx *sql.Tx) error {
		var result sql.Result
		var err error
		if exists {
			result, err = tx.ExecContext(ctx, `UPDATE srv_cluster_state SET value=?,updated_at=? WHERE key=? AND node_id='' AND value=?`, encoded, time.Now().UTC(), clusterPrimaryStateKey, oldValue)
		} else if s.store.DriverName() == "mysql" || s.store.DriverName() == "mariadb" {
			result, err = tx.ExecContext(ctx, `INSERT INTO srv_cluster_state(key,node_id,value,updated_at) VALUES(?,?,?,?) ON DUPLICATE KEY UPDATE key=key`, clusterPrimaryStateKey, "", encoded, time.Now().UTC())
		} else {
			result, err = tx.ExecContext(ctx, `INSERT INTO srv_cluster_state(key,node_id,value,updated_at) VALUES(?,?,?,?) ON CONFLICT(key,node_id) DO NOTHING`, clusterPrimaryStateKey, "", encoded, time.Now().UTC())
		}
		if err != nil {
			return fmt.Errorf("compare and set cluster primary: %w", err)
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("check cluster primary transition: %w", err)
		}
		updated = rows == 1
		return nil
	})
	return updated, err
}
