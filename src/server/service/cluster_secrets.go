package service

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/store"
)

// SyncSecrets reconciles the local secrets file with the encrypted cluster
// snapshot. The first node seeds an empty snapshot; subsequent file edits are
// uploaded only when the shared version has not changed since the last poll.
func (s *ClusterService) SyncSecrets(ctx context.Context) error {
	if s == nil || s.store == nil || s.configDir == "" {
		return nil
	}
	s.secretSyncMu.Lock()
	defer s.secretSyncMu.Unlock()
	path := filepath.Join(s.configDir, "secrets.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read local cluster secrets: %w", err)
	}
	localHash := sha256.Sum256(data)
	localHashText := hex.EncodeToString(localHash[:])
	localValues, err := decodeSecretLeaves(data)
	if err != nil {
		return fmt.Errorf("parse local cluster secrets: %w", err)
	}
	cfg, err := config.LoadServerConfigFromDir(s.configDir)
	if err != nil {
		return fmt.Errorf("load local cluster encryption key: %w", err)
	}
	key, err := crypto.DecodeKey(cfg.Server.Security.RuntimeEncryptionKey())
	if err != nil {
		return fmt.Errorf("decode local cluster encryption key: %w", err)
	}
	rows, err := s.store.ListClusterSecrets(ctx)
	if err != nil {
		return fmt.Errorf("list cluster secrets: %w", err)
	}
	for _, row := range rows {
		if row.Key != "security.encryption_key_rotation" {
			continue
		}
		value, err := config.DecryptSecretValue(key, row.ValueEnc)
		if err != nil {
			var wrapped string
			queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
			readErr := s.store.ServerDB.QueryRowContext(queryCtx, `SELECT value FROM app_secrets WHERE name='encryption_key_previous'`).Scan(&wrapped)
			cancelQuery()
			if readErr == nil && strings.HasPrefix(wrapped, "enc:v1:") {
				if old, openErr := crypto.DecryptGCM(key, strings.TrimPrefix(wrapped, "enc:v1:")); openErr == nil {
					value, err = config.DecryptSecretValue(old, row.ValueEnc)
				}
			}
		}
		if err != nil {
			return fmt.Errorf("decrypt cluster encryption-key rotation: %w", err)
		}
		secrets, secretNames, decodedKey, err := decodeEncryptionKeyRotation(value, row.Version)
		if err != nil {
			return err
		}
		if err := config.ApplySecretsSnapshot(s.configDir, secrets, secretNames); err != nil {
			return fmt.Errorf("apply cluster encryption-key rotation: %w", err)
		}
		key = decodedKey
		break
	}
	version, err := s.store.GetClusterSecretVersion(ctx)
	if err != nil {
		return fmt.Errorf("read cluster secrets version: %w", err)
	}
	previousHash, previousVersion, initialized := s.secretSyncSnapshot()
	if len(rows) == 0 {
		for name, value := range localValues {
			if err := s.writeClusterSecret(ctx, key, name, value, nil); err != nil {
				return s.auditClusterSecretConflict(ctx, name, err)
			}
		}
		version, err = s.store.GetClusterSecretVersion(ctx)
		if err != nil {
			return fmt.Errorf("read seeded cluster secrets version: %w", err)
		}
		s.recordSecretSync(localHashText, version)
		return nil
	}
	if initialized && previousHash != localHashText && previousVersion == version {
		fileCtx := WithAuditSource(ctx, "config_file")
		if err := s.uploadLocalSecretChanges(fileCtx, key, localValues, rows); err != nil {
			return err
		}
		version, err = s.store.GetClusterSecretVersion(ctx)
		if err != nil {
			return fmt.Errorf("read updated cluster secrets version: %w", err)
		}
		s.recordSecretSync(localHashText, version)
		return nil
	}
	if !initialized || previousVersion != version || previousHash != localHashText {
		shared := make(map[string]any, len(rows))
		for _, row := range rows {
			if row.Key == "security.encryption_key" || row.Key == "security.encryption_key_rotation" {
				continue
			}
			value, err := config.DecryptSecretValue(key, row.ValueEnc)
			if err != nil {
				return fmt.Errorf("decrypt cluster secret %s: %w", row.Key, err)
			}
			var decoded any
			if err := yaml.Unmarshal([]byte(value), &decoded); err != nil {
				return fmt.Errorf("decode cluster secret %s: %w", row.Key, err)
			}
			shared[row.Key] = decoded
		}
		if initialized && previousHash != localHashText && previousVersion != version {
			fileCtx := WithAuditSource(ctx, "config_file")
			for name, localValue := range localValues {
				sharedValue, exists := shared[name]
				localEncoded, marshalErr := yaml.Marshal(localValue)
				if marshalErr != nil {
					return fmt.Errorf("encode local cluster secret %s: %w", name, marshalErr)
				}
				sharedEncoded, sharedErr := yaml.Marshal(sharedValue)
				if exists && sharedErr != nil {
					return fmt.Errorf("encode shared cluster secret %s: %w", name, sharedErr)
				}
				if exists && strings.TrimSpace(string(localEncoded)) == strings.TrimSpace(string(sharedEncoded)) {
					continue
				}
				if err := s.recordClusterSecretAudit(fileCtx, name, true); err != nil {
					return err
				}
			}
			for name := range shared {
				if _, exists := localValues[name]; exists {
					continue
				}
				if err := s.recordClusterSecretAudit(fileCtx, name, true); err != nil {
					return err
				}
			}
		}
		if err := config.ApplySecretsSnapshot(s.configDir, shared, secretKeys(localValues, rows)); err != nil {
			return fmt.Errorf("apply cluster secrets snapshot: %w", err)
		}
		updated, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read synchronized secrets file: %w", err)
		}
		hash := sha256.Sum256(updated)
		s.recordSecretSync(hex.EncodeToString(hash[:]), version)
	}
	if err := s.cleanupEncryptionKeyRotation(ctx); err != nil {
		return err
	}
	return nil
}

func decodeEncryptionKeyRotation(value string, rowVersion int64) (map[string]any, []string, []byte, error) {
	var encodedKey, rotatedAt string
	var payload map[string]any
	if err := yaml.Unmarshal([]byte(value), &payload); err == nil && payload != nil {
		encodedKey, _ = payload["security.encryption_key"].(string)
		rotatedAt = clusterYAMLTimestamp(payload["security.encryption_key_rotated_at"])
		if payloadVersion, ok := payload["security.encryption_key_version"].(int); !ok || int64(payloadVersion) != rowVersion {
			return nil, nil, nil, errors.New("cluster encryption-key rotation version does not match its envelope")
		}
	} else if err := yaml.Unmarshal([]byte(value), &encodedKey); err != nil {
		return nil, nil, nil, fmt.Errorf("decode cluster encryption-key rotation: %w", err)
	}
	decodedKey, err := crypto.DecodeKey(encodedKey)
	if err != nil || len(decodedKey) != 32 {
		return nil, nil, nil, errors.New("cluster encryption-key rotation contains an invalid key")
	}
	if rowVersion < 1 {
		return nil, nil, nil, errors.New("cluster encryption-key rotation has an invalid version")
	}
	secrets := map[string]any{"security.encryption_key": encodedKey, "security.encryption_key_version": rowVersion}
	names := []string{"security.encryption_key", "security.encryption_key_version"}
	if rotatedAt != "" {
		if _, err := time.Parse(time.RFC3339, rotatedAt); err != nil {
			return nil, nil, nil, fmt.Errorf("validate cluster encryption-key rotation timestamp: %w", err)
		}
		secrets["security.encryption_key_rotated_at"] = rotatedAt
		names = append(names, "security.encryption_key_rotated_at")
	}
	return secrets, names, decodedKey, nil
}

func clusterYAMLTimestamp(value any) string {
	switch timestamp := value.(type) {
	case string:
		return timestamp
	case time.Time:
		return timestamp.UTC().Format(time.RFC3339)
	default:
		return ""
	}
}

func (s *ClusterService) cleanupEncryptionKeyRotation(ctx context.Context) error {
	var target int64
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.ServerDB.QueryRowContext(queryCtx, `SELECT version FROM srv_secrets WHERE key='security.encryption_key_rotation'`).Scan(&target)
	cancelQuery()
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	queryCtx, cancelQuery = context.WithTimeout(ctx, 60*time.Second)
	defer cancelQuery()
	rows, err := s.store.ServerDB.QueryContext(queryCtx, `SELECT id,server_security_encryption_key_version FROM srv_nodes WHERE status<>'offline' ORDER BY id`)
	if err != nil {
		return err
	}
	ready := true
	sawNode := false
	for rows.Next() {
		var id string
		var version int64
		if err := rows.Scan(&id, &version); err != nil {
			_ = rows.Close()
			return err
		}
		sawNode = true
		if version < target {
			ready = false
		}
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return err
	}
	if !ready || !sawNode {
		return nil
	}
	return s.store.WriteServer(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `DELETE FROM srv_secrets WHERE key='security.encryption_key_rotation' AND version=?`, target)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil || count == 0 {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE srv_config_meta SET version=version+1,updated_at=? WHERE id=1`, time.Now().UTC().Unix())
		return err
	})
}

func (s *ClusterService) writeClusterSecret(ctx context.Context, key []byte, name string, value any, expected *int64) error {
	encoded, err := yaml.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode cluster secret %s: %w", name, err)
	}
	ciphertext, err := config.EncryptSecretValue(key, string(encoded))
	if err != nil {
		return fmt.Errorf("encrypt cluster secret %s: %w", name, err)
	}
	if _, err := s.store.SetClusterSecret(ctx, name, ciphertext, ClusterNodeID(), expected); err != nil {
		return fmt.Errorf("store cluster secret %s: %w", name, err)
	}
	if err := s.recordClusterSecretAudit(ctx, name, false); err != nil {
		return err
	}
	return nil
}

func (s *ClusterService) recordClusterSecretAudit(ctx context.Context, key string, conflict bool) error {
	details := "node=" + ClusterNodeID()
	if conflict {
		details += " conflict=true"
	}
	if err := NewAuditService(s.store).RecordEvent(ctx, nil, "system", "config.secret_changed", key, details, "", ""); err != nil {
		return fmt.Errorf("audit cluster secret change %s: %w", key, err)
	}
	return nil
}

func (s *ClusterService) auditClusterSecretConflict(ctx context.Context, key string, err error) error {
	if !errors.Is(err, store.ErrClusterSecretRevisionConflict) {
		return err
	}
	if auditErr := s.recordClusterSecretAudit(ctx, key, true); auditErr != nil {
		return errors.Join(err, auditErr)
	}
	return err
}

func (s *ClusterService) uploadLocalSecretChanges(ctx context.Context, key []byte, local map[string]any, rows []store.ClusterSecret) error {
	shared := make(map[string]store.ClusterSecret, len(rows))
	for _, row := range rows {
		if row.Key == "security.encryption_key" || row.Key == "security.encryption_key_rotation" {
			continue
		}
		shared[row.Key] = row
	}
	for name, value := range local {
		row, exists := shared[name]
		if exists {
			decoded, err := config.DecryptSecretValue(key, row.ValueEnc)
			if err != nil {
				return fmt.Errorf("decrypt cluster secret %s: %w", name, err)
			}
			encoded, err := yaml.Marshal(value)
			if err != nil {
				return fmt.Errorf("encode local cluster secret %s: %w", name, err)
			}
			if strings.TrimSpace(decoded) == strings.TrimSpace(string(encoded)) {
				continue
			}
			revision := row.Version
			if err := s.writeClusterSecret(ctx, key, name, value, &revision); err != nil {
				if errors.Is(err, store.ErrClusterSecretRevisionConflict) {
					if auditErr := s.recordClusterSecretAudit(ctx, name, true); auditErr != nil {
						return errors.Join(err, auditErr)
					}
				}
				return err
			}
			continue
		}
		if err := s.writeClusterSecret(ctx, key, name, value, nil); err != nil {
			return s.auditClusterSecretConflict(ctx, name, err)
		}
	}
	for name, row := range shared {
		if _, exists := local[name]; exists {
			continue
		}
		if err := s.store.DeleteClusterSecret(ctx, name, &row.Version); err != nil {
			if errors.Is(err, store.ErrClusterSecretRevisionConflict) {
				if auditErr := s.recordClusterSecretAudit(ctx, name, true); auditErr != nil {
					return errors.Join(err, auditErr)
				}
			}
			return fmt.Errorf("remove cluster secret %s: %w", name, err)
		}
		if err := s.recordClusterSecretAudit(ctx, name, false); err != nil {
			return err
		}
	}
	return nil
}

func decodeSecretLeaves(data []byte) (map[string]any, error) {
	root := map[string]any{}
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, err
	}
	values := make(map[string]any)
	var walk func(string, any)
	walk = func(prefix string, value any) {
		if mapping, ok := value.(map[string]any); ok && len(mapping) > 0 {
			for key, child := range mapping {
				name := key
				if prefix != "" {
					name = prefix + "." + key
				}
				walk(name, child)
			}
			return
		}
		if prefix != "" && prefix != "app_secrets" && !strings.HasPrefix(prefix, "app_secrets.") && prefix != "security.encryption_key" {
			values[prefix] = value
		}
	}
	for key, value := range root {
		walk(key, value)
	}
	return values, nil
}

func secretKeys(local map[string]any, rows []store.ClusterSecret) []string {
	keys := make([]string, 0, len(local)+len(rows))
	seen := make(map[string]struct{}, len(local)+len(rows))
	for name := range local {
		keys = append(keys, name)
		seen[name] = struct{}{}
	}
	for _, row := range rows {
		if row.Key == "security.encryption_key" {
			continue
		}
		if _, ok := seen[row.Key]; !ok {
			keys = append(keys, row.Key)
		}
	}
	return keys
}
