package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service/securitykey"
	"github.com/webappsgo/caslink/src/server/store"
	"gopkg.in/yaml.v3"
)

const (
	installationSecretGrace = 7 * 24 * time.Hour
	encryptionKeyGrace      = 30 * 24 * time.Hour
)

// RootSecretRotationRequest describes an already-authorized rotation. The
// service deliberately does not accept or return secret values.
type RootSecretRotationRequest struct {
	Name     string
	Actor    string
	Reason   string
	SourceIP string
}

// RootSecretRotationResult contains non-sensitive rotation metadata.
type RootSecretRotationResult struct {
	Name       string
	Version    int
	RotatedAt  time.Time
	PreviousTo time.Time
	Recovered  bool
}

// RootSecretRotationService owns the shared rotation workflow. ClusterHealth
// must return an error if any participating node is degraded; it is mandatory
// in cluster mode so callers cannot accidentally skip the cluster safety gate.
type RootSecretRotationService struct {
	store         *store.Store
	configDir     string
	encryptionKey []byte
	keyChangeHook func(context.Context, []byte, []byte, int) error
}

func NewRootSecretRotationService(st *store.Store, configDir string, encryptionKey []byte, clusterHealth func(context.Context) error) (*RootSecretRotationService, error) {
	if st == nil || strings.TrimSpace(configDir) == "" {
		return nil, errors.New("root secret rotation requires a store and configuration directory")
	}
	if clusterHealth != nil {
		st.SetSecretRotationHealthCheck(clusterHealth)
	}
	return &RootSecretRotationService{store: st, configDir: configDir, encryptionKey: append([]byte(nil), encryptionKey...)}, nil
}

// SetEncryptionKeyChangeHook registers key-dependent storage/runtime updates
// owned by the server wiring, including encrypted export files and live service
// instances. The hook must be idempotent because startup recovery may retry it.
func (s *RootSecretRotationService) SetEncryptionKeyChangeHook(hook func(context.Context, []byte, []byte, int) error) {
	if s != nil {
		s.keyChangeHook = hook
	}
}

// RecoverPending completes interrupted root-secret work. The server should
// call this after configuration/database initialization and before serving.
func (s *RootSecretRotationService) RecoverPending(ctx context.Context) error {
	if s == nil || s.store == nil {
		return errors.New("root secret rotation service is unavailable")
	}
	for _, name := range []string{"installation_secret", "encryption_key"} {
		if err := s.store.WithSecretRotationRecoveryLock(ctx, name, func(lockCtx context.Context) error {
			return s.recoverPendingSecret(lockCtx, name)
		}); err != nil {
			return fmt.Errorf("recover %s rotation: %w", name, err)
		}
	}
	return nil
}

func (s *RootSecretRotationService) recoverPendingSecret(ctx context.Context, name string) error {
	var intent string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.ServerDB.QueryRowContext(queryCtx, `SELECT value FROM app_secrets WHERE name=?`, name+"_rotation_audit").Scan(&intent)
	cancelQuery()
	if errors.Is(err, sql.ErrNoRows) && name == "encryption_key" {
		staged := filepath.Join(s.configDir, "secrets.yml.new")
		if _, statErr := os.Stat(staged); statErr == nil {
			var metadata struct {
				Actor     string `json:"actor"`
				Reason    string `json:"reason"`
				SourceIP  string `json:"source_ip"`
				StartedAt string `json:"started_at"`
			}
			metaData, readErr := os.ReadFile(staged + ".rotation")
			if readErr != nil {
				return fmt.Errorf("staged encryption key has no recoverable rotation metadata: %w", readErr)
			}
			if err := json.Unmarshal(metaData, &metadata); err != nil {
				return err
			}
			next, err := readStagedKey(staged)
			if err != nil {
				return err
			}
			if len(s.encryptionKey) != 32 {
				return errors.New("staged encryption rotation has no active previous key")
			}
			version, err := readStagedKeyVersion(staged)
			if err != nil {
				return err
			}
			rotatedAt, err := readStagedKeyRotatedAt(staged)
			if err != nil {
				return err
			}
			if err := s.persistEncryptionRotation(ctx, s.encryptionKey, next, metadata, version, rotatedAt); err != nil {
				return err
			}
			if err := s.activateStagedEncryptionKey(staged); err != nil {
				return err
			}
			if err := s.reencryptDependentData(ctx, s.encryptionKey, next, version); err != nil {
				return err
			}
			s.encryptionKey = append([]byte(nil), next...)
			return s.finishRotationAudit(ctx, name, metadata.Actor, metadata.Reason, metadata.SourceIP, true)
		}
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var metadata struct {
		Actor     string `json:"actor"`
		Reason    string `json:"reason"`
		SourceIP  string `json:"source_ip"`
		StartedAt string `json:"started_at"`
	}
	if err := json.Unmarshal([]byte(intent), &metadata); err != nil {
		return fmt.Errorf("decode %s rotation intent: %w", name, err)
	}
	if name == "encryption_key" {
		staged := filepath.Join(s.configDir, "secrets.yml.new")
		_, stagedErr := os.Stat(staged)
		if errors.Is(stagedErr, os.ErrNotExist) {
			var hasPrevious int
			queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
			err := s.store.ServerDB.QueryRowContext(queryCtx, `SELECT COUNT(*) FROM app_secrets WHERE name='encryption_key_previous'`).Scan(&hasPrevious)
			cancelQuery()
			if err != nil {
				return err
			}
			if hasPrevious == 0 {
				if err := s.deleteUncommittedEncryptionRotationIntent(ctx); err != nil {
					return fmt.Errorf("discard encryption rotation intent without a staged key: %w", err)
				}
				_ = os.Remove(staged + ".rotation")
				return nil
			}
		} else if stagedErr != nil {
			return fmt.Errorf("inspect staged encryption key: %w", stagedErr)
		}
	}
	if name == "installation_secret" {
		old, err := s.appSecretBytes(ctx, "installation_secret_previous")
		if err != nil {
			return err
		}
		current, err := s.appSecretBytes(ctx, "installation_secret")
		if err != nil {
			return err
		}
		if err := s.rebaseInstallationSecret(ctx, old, current); err != nil {
			return err
		}
	} else {
		staged := filepath.Join(s.configDir, "secrets.yml.new")
		current, currentErr := s.readCurrentEncryptionKey()
		stagedKey, stagedErr := readStagedKey(staged)
		if currentErr != nil {
			if stagedErr != nil {
				return fmt.Errorf("recover encryption rotation: active and staged keys are unavailable: %w", errors.Join(currentErr, stagedErr))
			}
			current = stagedKey
			stagedVersion, versionErr := readStagedKeyVersion(staged)
			if versionErr != nil {
				return versionErr
			}
			rotatedAt, rotatedErr := readStagedKeyRotatedAt(staged)
			if rotatedErr != nil {
				return rotatedErr
			}
			old := s.encryptionKey
			if len(old) != 32 {
				return errors.New("recover encryption rotation: previous key unavailable")
			}
			if _, err := s.previousEncryptionKey(ctx, current); errors.Is(err, sql.ErrNoRows) {
				if err := s.persistEncryptionRotation(ctx, old, current, metadata, stagedVersion, rotatedAt); err != nil {
					return err
				}
			}
			if err := s.activateStagedEncryptionKey(staged); err != nil {
				return err
			}
		} else if stagedErr == nil && !bytes.Equal(current, stagedKey) {
			oldFromStaged, wrappedErr := s.previousEncryptionKey(ctx, stagedKey)
			if errors.Is(wrappedErr, sql.ErrNoRows) {
				version, versionErr := readStagedKeyVersion(staged)
				if versionErr != nil {
					return versionErr
				}
				rotatedAt, rotatedErr := readStagedKeyRotatedAt(staged)
				if rotatedErr != nil {
					return rotatedErr
				}
				if err := s.persistEncryptionRotation(ctx, current, stagedKey, metadata, version, rotatedAt); err != nil {
					return err
				}
			} else if wrappedErr != nil {
				return fmt.Errorf("recover encryption rotation: staged key cannot open the previous value: %w", wrappedErr)
			} else if !bytes.Equal(oldFromStaged, current) {
				return errors.New("recover encryption rotation: staged key does not match the active previous key")
			}
			if err := s.activateStagedEncryptionKey(staged); err != nil {
				return err
			}
			current = stagedKey
		} else if errors.Is(stagedErr, os.ErrNotExist) {
			if _, keyErr := s.previousEncryptionKey(ctx, current); keyErr != nil {
				handled, recoveryErr := s.recoverClusterEncryptionRotation(ctx, current, metadata)
				if recoveryErr != nil {
					return recoveryErr
				}
				if !handled {
					if err := s.discardUnactivatedEncryptionRotation(ctx); err != nil {
						return err
					}
				}
				return nil
			}
		}
		old, err := s.previousEncryptionKey(ctx, current)
		if err != nil {
			return err
		}
		version, err := readStagedKeyVersion(filepath.Join(s.configDir, "secrets.yml"))
		if err != nil {
			return err
		}
		if err := s.reencryptDependentData(ctx, old, current, version); err != nil {
			return err
		}
		s.encryptionKey = append([]byte(nil), current...)
	}
	return s.finishRotationAudit(ctx, name, metadata.Actor, metadata.Reason, metadata.SourceIP, true)
}

// Rotate changes installation_secret or encryption_key, preserving its
// previous value and durable intent until dependent work and audit complete.
func (s *RootSecretRotationService) Rotate(ctx context.Context, request RootSecretRotationRequest) (RootSecretRotationResult, error) {
	var result RootSecretRotationResult
	if s == nil || s.store == nil {
		return result, errors.New("root secret rotation service is unavailable")
	}
	err := s.store.WithSecretRotationLock(ctx, request.Name, func(lockCtx context.Context) error {
		var rotateErr error
		result, rotateErr = s.rotateLocked(lockCtx, request)
		return rotateErr
	})
	if err != nil {
		return result, err
	}
	return result, nil
}

func (s *RootSecretRotationService) writeEncryptionRotationIntent(ctx context.Context, intent string) error {
	updatedAt := time.Now().UTC().Format(time.RFC3339Nano)
	return s.store.WriteServer(ctx, func(tx *sql.Tx) error {
		var previous int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets WHERE name='encryption_key_previous'`).Scan(&previous); err != nil {
			return err
		}
		if previous != 0 {
			return errors.New("rotation refused while a previous encryption key exists")
		}
		var pending int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets WHERE name='encryption_key_rotation_audit'`).Scan(&pending); err != nil {
			return err
		}
		if pending != 0 {
			return errors.New("an encryption-key rotation is already pending recovery")
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES('encryption_key_rotation_audit',?,1,?)`, intent, updatedAt)
		return err
	})
}

func (s *RootSecretRotationService) ensureNoEncryptionRotationStagingFiles() error {
	for _, candidate := range []string{filepath.Join(s.configDir, "secrets.yml.new"), filepath.Join(s.configDir, "secrets.yml.new.rotation")} {
		if _, err := os.Lstat(candidate); err == nil {
			return fmt.Errorf("encryption rotation staging file already exists: %s", filepath.Base(candidate))
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (s *RootSecretRotationService) deleteUncommittedEncryptionRotationIntent(ctx context.Context) error {
	return s.store.WriteServer(ctx, func(tx *sql.Tx) error {
		var previous int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets WHERE name='encryption_key_previous'`).Scan(&previous); err != nil {
			return err
		}
		if previous != 0 {
			return errors.New("cannot remove encryption-key rotation intent after previous key persistence")
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM app_secrets WHERE name='encryption_key_rotation_audit'`)
		return err
	})
}

func (s *RootSecretRotationService) discardUnactivatedEncryptionRotation(ctx context.Context) error {
	return s.store.WriteServer(ctx, func(tx *sql.Tx) error {
		var pending int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM srv_secrets WHERE key='security.encryption_key_rotation'`).Scan(&pending); err != nil && s.store.ClusterEnabled() {
			return err
		}
		if pending != 0 {
			return errors.New("cannot discard encryption rotation while a cluster key handoff exists")
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM app_secrets WHERE name IN ('encryption_key_previous','encryption_key_previous_until','encryption_key_rotation_audit')`)
		return err
	})
}

func (s *RootSecretRotationService) recoverClusterEncryptionRotation(ctx context.Context, previous []byte, metadata struct {
	Actor     string `json:"actor"`
	Reason    string `json:"reason"`
	SourceIP  string `json:"source_ip"`
	StartedAt string `json:"started_at"`
}) (bool, error) {
	if !s.store.ClusterEnabled() {
		return false, nil
	}
	var ciphertext string
	var version int64
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.ServerDB.QueryRowContext(queryCtx, `SELECT value_enc,version FROM srv_secrets WHERE key='security.encryption_key_rotation'`).Scan(&ciphertext, &version)
	cancelQuery()
	if errors.Is(err, sql.ErrNoRows) {
		if err := s.discardUnactivatedEncryptionRotation(ctx); err != nil {
			return true, err
		}
		return true, nil
	}
	if err != nil {
		return true, err
	}
	value, err := config.DecryptSecretValue(previous, ciphertext)
	if err != nil {
		return true, fmt.Errorf("decrypt cluster encryption-key handoff during recovery: %w", err)
	}
	secrets, names, next, err := decodeEncryptionKeyRotation(value, version)
	if err != nil {
		return true, err
	}
	old, err := s.previousEncryptionKey(ctx, next)
	if err != nil || !bytes.Equal(old, previous) {
		return true, errors.New("cluster encryption-key handoff does not match the staged previous key")
	}
	if err := config.ApplySecretsSnapshot(s.configDir, secrets, names); err != nil {
		return true, fmt.Errorf("activate cluster encryption key during recovery: %w", err)
	}
	if err := s.reencryptDependentData(ctx, previous, next, int(version)); err != nil {
		return true, err
	}
	s.encryptionKey = append([]byte(nil), next...)
	if err := s.finishRotationAudit(ctx, "encryption_key", metadata.Actor, metadata.Reason, metadata.SourceIP, true); err != nil {
		return true, err
	}
	return true, nil
}

func (s *RootSecretRotationService) rotateLocked(ctx context.Context, request RootSecretRotationRequest) (RootSecretRotationResult, error) {
	var result RootSecretRotationResult
	if s == nil || s.store == nil {
		return result, errors.New("root secret rotation service is unavailable")
	}
	if request.Name != "installation_secret" && request.Name != "encryption_key" {
		return result, errors.New("only installation_secret and encryption_key can be rotated")
	}
	if strings.TrimSpace(request.Actor) == "" || strings.EqualFold(strings.TrimSpace(request.Actor), "server.operator_token") {
		return result, errors.New("rotation actor must identify an authorized principal, not a credential")
	}
	if n := utf8.RuneCountInString(strings.TrimSpace(request.Reason)); n < 10 || n > 500 {
		return result, errors.New("rotation reason must contain 10 to 500 characters")
	}
	if err := s.store.ServerDB.PingContext(ctx); err != nil {
		return result, fmt.Errorf("rotation refused while the database is unavailable: %w", err)
	}
	if request.SourceIP == "" {
		request.SourceIP = "local"
	}
	now := time.Now().UTC()
	updatedAt := now.Format(time.RFC3339Nano)
	grace := installationSecretGrace
	if request.Name == "encryption_key" {
		grace = encryptionKeyGrace
	}
	result = RootSecretRotationResult{Name: request.Name, RotatedAt: now, PreviousTo: now.Add(grace)}
	intent, _ := json.Marshal(map[string]any{"actor": request.Actor, "reason": strings.TrimSpace(request.Reason), "source_ip": request.SourceIP, "started_at": now.Format(time.RFC3339Nano)})
	var previous, next []byte
	var nextVersion int
	var staged string
	rotationPersisted := false
	var err error
	if request.Name == "installation_secret" {
		previous, err = s.store.EnsureInstallationSecret()
		if err != nil {
			return result, err
		}
		if len(previous) != 32 {
			return RootSecretRotationResult{}, errors.New("stored installation secret is invalid")
		}
	} else {
		if len(s.encryptionKey) != 32 {
			return RootSecretRotationResult{}, errors.New("current encryption key is unavailable")
		}
		previous = append([]byte(nil), s.encryptionKey...)
		if err := s.ensureNoEncryptionRotationStagingFiles(); err != nil {
			return RootSecretRotationResult{}, err
		}
		if err := s.writeEncryptionRotationIntent(ctx, string(intent)); err != nil {
			return RootSecretRotationResult{}, err
		}
		stagePath := filepath.Join(s.configDir, "secrets.yml.new")
		defer func() {
			if !rotationPersisted {
				_ = os.Remove(stagePath)
				_ = os.Remove(stagePath + ".rotation")
				cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				defer cancel()
				_ = s.deleteUncommittedEncryptionRotationIntent(cleanupCtx)
			}
		}()
		staged, nextVersion, err = s.stageEncryptionKey(request, now)
		if err != nil {
			return RootSecretRotationResult{}, err
		}
		next, err = readStagedKey(staged)
		if err != nil {
			return RootSecretRotationResult{}, err
		}
		result.Version = nextVersion
	}
	if request.Name == "installation_secret" {
		next = make([]byte, 32)
		if _, err := rand.Read(next); err != nil {
			return result, err
		}
	}
	previousValue := base64.StdEncoding.EncodeToString(previous)
	if request.Name == "encryption_key" {
		wrapped, err := appcrypto.EncryptGCM(next, previous)
		if err != nil {
			return result, err
		}
		previousValue = "enc:v1:" + wrapped
	}
	err = s.store.WriteServer(ctx, func(tx *sql.Tx) error {
		var existing string
		err := tx.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name=?`, request.Name+"_previous").Scan(&existing)
		if err == nil {
			return errors.New("rotation refused while a previous value exists")
		}
		if err != sql.ErrNoRows {
			return err
		}
		if request.Name == "installation_secret" {
			if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?) ON CONFLICT(name) DO NOTHING`, request.Name+"_rotation_audit", string(intent), updatedAt); err != nil {
				return err
			}
		} else {
			var persistedIntent string
			if err := tx.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name='encryption_key_rotation_audit'`).Scan(&persistedIntent); err != nil {
				return fmt.Errorf("encryption-key rotation intent is not durable: %w", err)
			}
			if persistedIntent != string(intent) {
				return errors.New("encryption-key rotation intent changed before key staging")
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,1,?)`, request.Name+"_previous", previousValue, updatedAt); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,1,?)`, request.Name+"_previous_until", result.PreviousTo.Format(time.RFC3339Nano), updatedAt); err != nil {
			return err
		}
		if request.Name == "installation_secret" {
			_, err = tx.ExecContext(ctx, `UPDATE app_secrets SET value=?,version=version+1,updated_at=? WHERE name=?`, base64.StdEncoding.EncodeToString(next), updatedAt, request.Name)
			if err != nil {
				return err
			}
			return tx.QueryRowContext(ctx, `SELECT version FROM app_secrets WHERE name=?`, request.Name).Scan(&result.Version)
		}
		if s.store.ClusterEnabled() {
			rows, err := tx.QueryContext(ctx, `SELECT key,value_enc FROM srv_secrets WHERE key<>'security.encryption_key_rotation'`)
			if err != nil {
				return err
			}
			type sharedSecret struct{ name, ciphertext string }
			var secrets []sharedSecret
			for rows.Next() {
				var row sharedSecret
				if err := rows.Scan(&row.name, &row.ciphertext); err != nil {
					_ = rows.Close()
					return err
				}
				secrets = append(secrets, row)
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return err
			}
			_ = rows.Close()
			for _, row := range secrets {
				plain, err := config.DecryptSecretValue(previous, row.ciphertext)
				if err != nil {
					return fmt.Errorf("decrypt cluster secret %s for key rotation", row.name)
				}
				resealed, err := config.EncryptSecretValue(next, plain)
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `UPDATE srv_secrets SET value_enc=?,version=version+1,updated_at=?,updated_by=? WHERE key=?`, resealed, now.Format(time.RFC3339Nano), ClusterNodeID(), row.name); err != nil {
					return err
				}
			}
			plain, err := marshalEncryptionKeyRotationPayload(next, nextVersion, now.Format(time.RFC3339))
			if err != nil {
				return err
			}
			ciphertext, err := config.EncryptSecretValue(previous, string(plain))
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM srv_secrets WHERE key='security.encryption_key_rotation'`); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO srv_secrets(key,value_enc,version,updated_at,updated_by) VALUES('security.encryption_key_rotation',?,?,?,?)`, ciphertext, nextVersion, now.Format(time.RFC3339Nano), ClusterNodeID()); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE srv_config_meta SET version=version+1,updated_at=? WHERE id=1`, now.Unix()); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return RootSecretRotationResult{}, err
	}
	if request.Name == "encryption_key" {
		rotationPersisted = true
		if err := s.activateStagedEncryptionKey(staged); err != nil {
			return result, fmt.Errorf("activate staged encryption key: %w", err)
		}
		if err := s.reencryptDependentData(ctx, previous, next, nextVersion); err != nil {
			return result, fmt.Errorf("reencrypt dependent data: %w", err)
		}
		s.encryptionKey = append([]byte(nil), next...)
	} else if err := s.rebaseInstallationSecret(ctx, previous, next); err != nil {
		return result, fmt.Errorf("rebase installation-secret data: %w", err)
	}
	if err := s.finishRotationAudit(ctx, request.Name, request.Actor, strings.TrimSpace(request.Reason), request.SourceIP, false); err != nil {
		return result, err
	}
	return result, nil
}

func (s *RootSecretRotationService) stageEncryptionKey(request RootSecretRotationRequest, now time.Time) (string, int, error) {
	path := filepath.Join(s.configDir, "secrets.yml")
	if err := s.ensureNoEncryptionRotationStagingFiles(); err != nil {
		return "", 0, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", 0, fmt.Errorf("read secrets.yml: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return "", 0, fmt.Errorf("parse secrets.yml: %w", err)
	}
	if document.Kind != yaml.DocumentNode || len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return "", 0, errors.New("secrets.yml root must be a mapping")
	}
	root := document.Content[0]
	security := mappingValue(root, "security", true)
	version := 1
	versionNode := mappingValue(security, "encryption_key_version", false)
	if versionNode != nil {
		if parsed, parseErr := strconv.Atoi(versionNode.Value); parseErr == nil {
			version = parsed + 1
		}
	}
	next := make([]byte, 32)
	if _, err := rand.Read(next); err != nil {
		return "", 0, err
	}
	// Re-encrypt file-backed secrets while preserving the YAML node comments.
	if err := rekeyYAMLSecrets(root, s.encryptionKey, next); err != nil {
		return "", 0, err
	}
	setMappingScalar(security, "encryption_key", base64.StdEncoding.EncodeToString(next))
	setMappingScalar(security, "encryption_key_version", strconv.Itoa(version))
	setMappingScalar(security, "encryption_key_rotated_at", now.Format(time.RFC3339))
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return "", 0, err
	}
	metadata, _ := json.Marshal(map[string]string{"actor": request.Actor, "reason": strings.TrimSpace(request.Reason), "source_ip": request.SourceIP, "started_at": now.Format(time.RFC3339Nano)})
	if err := writePrivateSynced(filepath.Join(s.configDir, "secrets.yml.new.rotation"), metadata); err != nil {
		return "", 0, err
	}
	f, err := os.OpenFile(filepath.Join(s.configDir, "secrets.yml.new"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return "", 0, err
	}
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(encoded)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return "", 0, err
	}
	if closeErr != nil {
		return "", 0, closeErr
	}
	return filepath.Join(s.configDir, "secrets.yml.new"), version, nil
}

func writePrivateSynced(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	err = dir.Sync()
	_ = dir.Close()
	return err
}

func (s *RootSecretRotationService) activateStagedEncryptionKey(staged string) error {
	if err := os.Rename(staged, filepath.Join(s.configDir, "secrets.yml")); err != nil {
		return err
	}
	dir, err := os.Open(s.configDir)
	if err != nil {
		return err
	}
	err = dir.Sync()
	_ = dir.Close()
	return err
}

func mappingValue(mapping *yaml.Node, key string, create bool) *yaml.Node {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i+1]
		}
	}
	if !create {
		return nil
	}
	value := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	mapping.Content = append(mapping.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
	return value
}

func setMappingScalar(mapping *yaml.Node, key, value string) {
	node := mappingValue(mapping, key, false)
	tag := "!!str"
	if key == "encryption_key_version" {
		tag = "!!int"
	}
	if node == nil {
		node = &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value}
		mapping.Content = append(mapping.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, node)
		return
	}
	node.Kind, node.Tag, node.Value = yaml.ScalarNode, tag, value
}

func rekeyYAMLSecrets(node *yaml.Node, previous, next []byte) error {
	if node.Kind == yaml.ScalarNode && node.Tag == "!!str" && strings.HasPrefix(node.Value, "enc:v1:") {
		plain, err := config.DecryptSecretValue(previous, node.Value)
		if err != nil {
			return fmt.Errorf("decrypt configured secret during key rotation: %w", err)
		}
		node.Value, err = config.EncryptSecretValue(next, plain)
		return err
	}
	for _, child := range node.Content {
		if err := rekeyYAMLSecrets(child, previous, next); err != nil {
			return err
		}
	}
	return nil
}

func readStagedKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, err
	}
	security, _ := root["security"].(map[string]any)
	encoded, _ := security["encryption_key"].(string)
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(key) != 32 {
		return nil, errors.New("staged encryption key is invalid")
	}
	return key, nil
}

func readStagedKeyVersion(path string) (int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		return 0, err
	}
	security, _ := root["security"].(map[string]any)
	switch v := security["encryption_key_version"].(type) {
	case int:
		return v, nil
	case int64:
		return int(v), nil
	case uint64:
		return int(v), nil
	case string:
		return strconv.Atoi(v)
	}
	return 0, errors.New("staged encryption key version is invalid")
}

func readStagedKeyRotatedAt(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		return "", err
	}
	security, _ := root["security"].(map[string]any)
	rotatedAt := clusterYAMLTimestamp(security["encryption_key_rotated_at"])
	if _, err := time.Parse(time.RFC3339, rotatedAt); err != nil {
		return "", errors.New("staged encryption key rotation timestamp is invalid")
	}
	return rotatedAt, nil
}

func marshalEncryptionKeyRotationPayload(key []byte, version int, rotatedAt string) ([]byte, error) {
	if len(key) != 32 || version < 1 {
		return nil, errors.New("cluster encryption-key rotation payload is invalid")
	}
	if _, err := time.Parse(time.RFC3339, rotatedAt); err != nil {
		return nil, errors.New("cluster encryption-key rotation timestamp is invalid")
	}
	return yaml.Marshal(map[string]any{
		"security.encryption_key":            base64.StdEncoding.EncodeToString(key),
		"security.encryption_key_version":    version,
		"security.encryption_key_rotated_at": rotatedAt,
	})
}

func (s *RootSecretRotationService) appSecretBytes(ctx context.Context, name string) ([]byte, error) {
	var encoded string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.ServerDB.QueryRowContext(queryCtx, `SELECT value FROM app_secrets WHERE name=?`, name).Scan(&encoded)
	cancelQuery()
	if err != nil {
		return nil, err
	}
	value, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(value) != 32 {
		return nil, fmt.Errorf("stored %s value is invalid", name)
	}
	return value, nil
}

func (s *RootSecretRotationService) readCurrentEncryptionKey() ([]byte, error) {
	data, err := os.ReadFile(filepath.Join(s.configDir, "secrets.yml"))
	if err != nil {
		return nil, err
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, err
	}
	security, _ := root["security"].(map[string]any)
	encoded, _ := security["encryption_key"].(string)
	value, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(value) != 32 {
		return nil, errors.New("active encryption key is invalid")
	}
	return value, nil
}

func (s *RootSecretRotationService) previousEncryptionKey(ctx context.Context, current []byte) ([]byte, error) {
	return previousEncryptionKeyForGrace(ctx, s.store, current)
}

func previousEncryptionKeyForGrace(ctx context.Context, st *store.Store, current []byte) ([]byte, error) {
	if st == nil || st.ServerDB == nil || len(current) != appcrypto.KeySize {
		return nil, errors.New("previous encryption key is unavailable")
	}
	var encoded string
	var expires string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 15*time.Second)
	err := st.ServerDB.QueryRowContext(queryCtx, `SELECT p.value,u.value FROM app_secrets p JOIN app_secrets u ON u.name='encryption_key_previous_until' WHERE p.name='encryption_key_previous'`).Scan(&encoded, &expires)
	cancelQuery()
	if err != nil {
		return nil, err
	}
	until, err := time.Parse(time.RFC3339, expires)
	if err != nil || !time.Now().UTC().Before(until) {
		return nil, errors.New("previous encryption key grace has expired")
	}
	if !strings.HasPrefix(encoded, "enc:v1:") {
		return nil, errors.New("previous encryption key is not wrapped")
	}
	plain, err := appcrypto.DecryptGCM(current, strings.TrimPrefix(encoded, "enc:v1:"))
	if err != nil {
		return nil, err
	}
	if len(plain) != appcrypto.KeySize {
		return nil, errors.New("wrapped previous encryption key is invalid")
	}
	return plain, nil
}

func (s *RootSecretRotationService) persistEncryptionRotation(ctx context.Context, previous, next []byte, metadata struct {
	Actor     string `json:"actor"`
	Reason    string `json:"reason"`
	SourceIP  string `json:"source_ip"`
	StartedAt string `json:"started_at"`
}, keyVersion int, rotatedAt string) error {
	w, err := appcrypto.EncryptGCM(next, previous)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	updatedAt := now.Format(time.RFC3339Nano)
	until := now.Add(encryptionKeyGrace).Format(time.RFC3339Nano)
	return s.store.WriteServer(ctx, func(tx *sql.Tx) error {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets WHERE name='encryption_key_previous'`).Scan(&exists); err != nil {
			return err
		}
		if exists != 0 {
			var hasIntent int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets WHERE name='encryption_key_rotation_audit'`).Scan(&hasIntent); err != nil {
				return err
			}
			if hasIntent != 0 {
				return nil
			}
			return errors.New("rotation refused while a previous encryption key exists")
		}
		intent, _ := json.Marshal(metadata)
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES('encryption_key_rotation_audit',?,1,?) ON CONFLICT(name) DO NOTHING`, string(intent), updatedAt); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES('encryption_key_previous',?,1,?)`, "enc:v1:"+w, updatedAt); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES('encryption_key_previous_until',?,1,?)`, until, updatedAt); err != nil {
			return err
		}
		if s.store.ClusterEnabled() {
			rows, err := tx.QueryContext(ctx, `SELECT key,value_enc FROM srv_secrets WHERE key<>'security.encryption_key_rotation'`)
			if err != nil {
				return err
			}
			type item struct{ k, v string }
			var values []item
			for rows.Next() {
				var v item
				if err := rows.Scan(&v.k, &v.v); err != nil {
					_ = rows.Close()
					return err
				}
				values = append(values, v)
			}
			err = rows.Err()
			_ = rows.Close()
			if err != nil {
				return err
			}
			for _, v := range values {
				plain, err := config.DecryptSecretValue(previous, v.v)
				if err != nil {
					return err
				}
				sealed, err := config.EncryptSecretValue(next, plain)
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `UPDATE srv_secrets SET value_enc=?,version=version+1,updated_at=?,updated_by=? WHERE key=?`, sealed, time.Now().UTC().Format(time.RFC3339Nano), ClusterNodeID(), v.k); err != nil {
					return err
				}
			}
			plain, err := marshalEncryptionKeyRotationPayload(next, keyVersion, rotatedAt)
			if err != nil {
				return err
			}
			sealed, err := config.EncryptSecretValue(previous, string(plain))
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO srv_secrets(key,value_enc,version,updated_at,updated_by) VALUES('security.encryption_key_rotation',?,?,?,?)`, sealed, keyVersion, time.Now().UTC().Format(time.RFC3339Nano), ClusterNodeID()); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE srv_config_meta SET version=version+1,updated_at=? WHERE id=1`, time.Now().UTC().Unix()); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *RootSecretRotationService) rebaseInstallationSecret(ctx context.Context, previous, next []byte) error {
	manager, err := securitykey.NewManager(s.configDir, previous, nil)
	if err != nil {
		return err
	}
	present, err := manager.HasPrivateKey()
	if err != nil || !present {
		return err
	}
	return manager.RebaseInstallationSecret(next)
}

func (s *RootSecretRotationService) reencryptDependentData(ctx context.Context, previous, next []byte, version int) error {
	if err := reencryptTOTP(ctx, s.store, previous, next); err != nil {
		return err
	}
	if err := reencryptCustomDomains(ctx, s.store, previous, next); err != nil {
		return err
	}
	if err := reencryptSecurityReports(ctx, s.store, previous, next); err != nil {
		return err
	}
	if err := reencryptBillingData(ctx, s.store, previous, next); err != nil {
		return err
	}
	var pendingExports int
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT COUNT(*) FROM privacy_requests WHERE kind='export' AND status='ready' AND file_path IS NOT NULL AND file_path<>''`).Scan(&pendingExports)
	cancelQuery()
	if err != nil {
		return fmt.Errorf("check encrypted privacy exports: %w", err)
	}
	if pendingExports > 0 && s.keyChangeHook == nil {
		return errors.New("privacy export re-encryption hook is unavailable")
	}
	if s.keyChangeHook != nil {
		if err := s.keyChangeHook(ctx, previous, next, version); err != nil {
			return fmt.Errorf("update key-dependent runtime and export storage: %w", err)
		}
	}
	return nil
}

func reencryptBillingData(ctx context.Context, st *store.Store, previous, next []byte) error {
	for _, table := range []struct{ name, id, column, where string }{
		{"billing_providers", "id", "credentials_ciphertext", ""},
		{"billing_tax_provider_credentials", "provider_id", "credentials_ciphertext", ""},
		{"billing_payment_methods", "id", "provider_reference", ""},
		{"billing_webhook_events", "id", "payload_ciphertext", ""},
		{"privacy_cleanup_outbox", "id", "reference_enc", "reference_enc<>''"},
	} {
		type item struct{ id, value string }
		if err := rotateRowsInBatches(ctx, func(ctx context.Context, cursor any) (*sql.Rows, error) {
			query := fmt.Sprintf("SELECT %s,%s FROM %s", table.id, table.column, table.name)
			if table.where != "" {
				query += " WHERE " + table.where
			}
			query += " ORDER BY " + table.id
			if cursor != nil {
				query = fmt.Sprintf("SELECT %s,%s FROM %s WHERE %s>? ORDER BY %s", table.id, table.column, table.name, table.id, table.id)
				if table.where != "" {
					query = fmt.Sprintf("SELECT %s,%s FROM %s WHERE %s AND %s>? ORDER BY %s", table.id, table.column, table.name, table.where, table.id, table.id)
				}
				return st.UsersDB.QueryContext(ctx, query, cursor)
			}
			return st.UsersDB.QueryContext(ctx, query)
		}, func(row item) any { return row.id }, func(rows *sql.Rows) (item, error) {
			var row item
			err := rows.Scan(&row.id, &row.value)
			return row, err
		}, func(rows []item) error {
			type update struct {
				id, value string
			}
			updates := make([]update, 0, len(rows))
			for _, row := range rows {
				prefix := ""
				value := row.value
				if table.name == "privacy_cleanup_outbox" && strings.HasPrefix(value, "enc:v1:") {
					prefix = "enc:v1:"
					value = strings.TrimPrefix(value, prefix)
				}
				sealed, changed, err := reencryptValue(previous, next, value)
				if err != nil {
					return fmt.Errorf("decrypt billing row %s in %s: %w", row.id, table.name, err)
				}
				if changed {
					updates = append(updates, update{id: row.id, value: prefix + sealed})
				}
			}
			query := fmt.Sprintf("UPDATE %s SET %s=? WHERE %s=?", table.name, table.column, table.id)
			return writeRootSecretRotationBatch(ctx, st, store.UsersRole, func(writeCtx context.Context, tx *sql.Tx) error {
				for _, row := range updates {
					if _, err := tx.ExecContext(writeCtx, query, row.value, row.id); err != nil {
						return fmt.Errorf("reencrypt billing row %s in %s: %w", row.id, table.name, err)
					}
				}
				return nil
			})
		}); err != nil {
			return fmt.Errorf("rotate billing encrypted data %s: %w", table.name, err)
		}
	}
	return nil
}

func reencryptValue(previous, next []byte, ciphertext string) (string, bool, error) {
	if ciphertext == "" {
		return ciphertext, false, nil
	}
	if _, err := appcrypto.DecryptGCM(next, ciphertext); err == nil {
		return ciphertext, false, nil
	}
	plain, err := appcrypto.DecryptGCM(previous, ciphertext)
	if err != nil {
		return "", false, err
	}
	resealed, err := appcrypto.EncryptGCM(next, plain)
	return resealed, err == nil, err
}

const rootSecretRotationBatchSize = 500
const rootSecretRotationBatchWriteTimeout = 60 * time.Second

func writeRootSecretRotationBatch(ctx context.Context, st *store.Store, role store.DBRole, apply func(context.Context, *sql.Tx) error) error {
	writeCtx, cancelWrite := context.WithTimeout(ctx, rootSecretRotationBatchWriteTimeout)
	defer cancelWrite()
	return st.WriteWithTimeout(writeCtx, role, rootSecretRotationBatchWriteTimeout, func(tx *sql.Tx) error {
		return apply(writeCtx, tx)
	})
}

func rotateRowsInBatches[T any](
	ctx context.Context,
	read func(context.Context, any) (*sql.Rows, error),
	key func(T) any,
	scan func(*sql.Rows) (T, error),
	apply func([]T) error,
) error {
	var cursor any
	for {
		queryCtx, cancelQuery := context.WithTimeout(ctx, 60*time.Second)
		rows, err := read(queryCtx, cursor)
		if err != nil {
			cancelQuery()
			return err
		}
		batch := make([]T, 0, rootSecretRotationBatchSize)
		var scanErr error
		for len(batch) < rootSecretRotationBatchSize && rows.Next() {
			item, err := scan(rows)
			if err != nil {
				scanErr = err
				break
			}
			batch = append(batch, item)
		}
		err = errors.Join(scanErr, rows.Err(), rows.Close())
		cancelQuery()
		if err != nil {
			return err
		}
		if len(batch) == 0 {
			return nil
		}
		if err := apply(batch); err != nil {
			return err
		}
		cursor = key(batch[len(batch)-1])
		if len(batch) < rootSecretRotationBatchSize {
			return nil
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func reencryptTOTP(ctx context.Context, st *store.Store, previous, next []byte) error {
	type item struct {
		id       int64
		secret   string
		original string
	}
	return rotateRowsInBatches(ctx, func(ctx context.Context, cursor any) (*sql.Rows, error) {
		if cursor == nil {
			return st.UsersDB.QueryContext(ctx, `SELECT id,secret FROM totp_secrets ORDER BY id`)
		}
		return st.UsersDB.QueryContext(ctx, `SELECT id,secret FROM totp_secrets WHERE id>? ORDER BY id`, cursor)
	}, func(row item) any { return row.id }, func(rows *sql.Rows) (item, error) {
		var row item
		err := rows.Scan(&row.id, &row.secret)
		row.original = row.secret
		return row, err
	}, func(rows []item) error {
		updates := make([]item, 0, len(rows))
		for _, row := range rows {
			if row.secret == "" {
				continue
			}
			const envelope = "enc:v1:"
			var sealed string
			if strings.HasPrefix(row.secret, envelope) {
				ciphertext := strings.TrimPrefix(row.secret, envelope)
				if _, err := appcrypto.DecryptGCM(next, ciphertext); err == nil {
					continue
				}
				plaintext, err := appcrypto.DecryptGCM(previous, ciphertext)
				if err != nil {
					return fmt.Errorf("decrypt TOTP row %d during key rotation: %w", row.id, err)
				}
				ciphertext, err = appcrypto.EncryptGCM(next, plaintext)
				if err != nil {
					return fmt.Errorf("encrypt TOTP row %d during key rotation: %w", row.id, err)
				}
				sealed = envelope + ciphertext
			} else {
				return fmt.Errorf("TOTP row %d has an unsupported secret envelope", row.id)
			}
			row.secret = sealed
			updates = append(updates, row)
		}
		return writeRootSecretRotationBatch(ctx, st, store.UsersRole, func(writeCtx context.Context, tx *sql.Tx) error {
			for _, row := range updates {
				if _, err := tx.ExecContext(writeCtx, `UPDATE totp_secrets SET secret=? WHERE id=? AND secret=?`, row.secret, row.id, row.original); err != nil {
					return err
				}
			}
			return nil
		})
	})
}

func reencryptCustomDomains(ctx context.Context, st *store.Store, previous, next []byte) error {
	type item struct {
		id                     int64
		credentials, cert, key string
	}
	return rotateRowsInBatches(ctx, func(ctx context.Context, cursor any) (*sql.Rows, error) {
		if cursor == nil {
			return st.UsersDB.QueryContext(ctx, `SELECT id,COALESCE(ssl_credentials,''),COALESCE(ssl_cert_pem,''),COALESCE(ssl_key_pem,'') FROM custom_domains ORDER BY id`)
		}
		return st.UsersDB.QueryContext(ctx, `SELECT id,COALESCE(ssl_credentials,''),COALESCE(ssl_cert_pem,''),COALESCE(ssl_key_pem,'') FROM custom_domains WHERE id>? ORDER BY id`, cursor)
	}, func(row item) any { return row.id }, func(rows *sql.Rows) (item, error) {
		var row item
		err := rows.Scan(&row.id, &row.credentials, &row.cert, &row.key)
		return row, err
	}, func(rows []item) error {
		type update struct {
			item
			changed bool
		}
		updates := make([]update, 0, len(rows))
		for _, row := range rows {
			var changed bool
			var err error
			if row.credentials, changed, err = reencryptValue(previous, next, row.credentials); err != nil {
				return fmt.Errorf("decrypt custom-domain credentials row %d: %w", row.id, err)
			}
			anyChanged := changed
			if row.cert, changed, err = reencryptValue(previous, next, row.cert); err != nil {
				return fmt.Errorf("decrypt custom-domain certificate row %d: %w", row.id, err)
			}
			anyChanged = anyChanged || changed
			if row.key, changed, err = reencryptValue(previous, next, row.key); err != nil {
				return fmt.Errorf("decrypt custom-domain private key row %d: %w", row.id, err)
			}
			updates = append(updates, update{item: row, changed: anyChanged || changed})
		}
		return writeRootSecretRotationBatch(ctx, st, store.UsersRole, func(writeCtx context.Context, tx *sql.Tx) error {
			for _, row := range updates {
				if !row.changed {
					continue
				}
				if _, err := tx.ExecContext(writeCtx, `UPDATE custom_domains SET ssl_credentials=?,ssl_cert_pem=?,ssl_key_pem=? WHERE id=?`, row.credentials, row.cert, row.key, row.id); err != nil {
					return err
				}
			}
			return nil
		})
	})
}

func reencryptSecurityReports(ctx context.Context, st *store.Store, previous, next []byte) error {
	type item struct{ id, alg, body, contact string }
	return rotateRowsInBatches(ctx, func(ctx context.Context, cursor any) (*sql.Rows, error) {
		if cursor == nil {
			return st.ServerDB.QueryContext(ctx, `SELECT tracking_id,body_alg,body_enc,COALESCE(contact_enc,'') FROM security_reports WHERE body_alg='aes-256-gcm' OR COALESCE(contact_enc,'')<>'' ORDER BY tracking_id`)
		}
		return st.ServerDB.QueryContext(ctx, `SELECT tracking_id,body_alg,body_enc,COALESCE(contact_enc,'') FROM security_reports WHERE tracking_id>? AND (body_alg='aes-256-gcm' OR COALESCE(contact_enc,'')<>'') ORDER BY tracking_id`, cursor)
	}, func(row item) any { return row.id }, func(rows *sql.Rows) (item, error) {
		var row item
		err := rows.Scan(&row.id, &row.alg, &row.body, &row.contact)
		return row, err
	}, func(rows []item) error {
		type update struct {
			item
			changed bool
		}
		updates := make([]update, 0, len(rows))
		for _, row := range rows {
			var changed bool
			var err error
			if row.alg == "aes-256-gcm" {
				if row.body, changed, err = reencryptValue(previous, next, row.body); err != nil {
					return fmt.Errorf("decrypt security report row %s: %w", row.id, err)
				}
			}
			bodyChanged := changed
			if row.contact, changed, err = reencryptValue(previous, next, row.contact); err != nil {
				return fmt.Errorf("decrypt security report contact row %s: %w", row.id, err)
			}
			updates = append(updates, update{item: row, changed: bodyChanged || changed})
		}
		return writeRootSecretRotationBatch(ctx, st, store.ServerRole, func(writeCtx context.Context, tx *sql.Tx) error {
			for _, row := range updates {
				if !row.changed {
					continue
				}
				if _, err := tx.ExecContext(writeCtx, `UPDATE security_reports SET body_enc=?,contact_enc=? WHERE tracking_id=?`, row.body, row.contact, row.id); err != nil {
					return err
				}
			}
			return nil
		})
	})
}

func (s *RootSecretRotationService) finishRotationAudit(ctx context.Context, name, actor, reason, ip string, recovered bool) error {
	if ip == "" {
		ip = "local"
	}
	action := "security.installation_secret_rotated"
	if name == "encryption_key" {
		action = "security.encryption_key_rotated"
	}
	if err := NewAuditService(s.store).RecordEvent(WithAuditSource(ctx, "api"), nil, "admin", action, "security", fmt.Sprintf("actor=%s; reason=%s; recovered=%t", actor, reason, recovered), ip, ""); err != nil {
		return fmt.Errorf("record root secret rotation audit event: %w", err)
	}
	if err := s.store.WriteServer(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM app_secrets WHERE name=?`, name+"_rotation_audit")
		return err
	}); err != nil {
		return err
	}
	if name == "encryption_key" {
		_ = os.Remove(filepath.Join(s.configDir, "secrets.yml.new.rotation"))
	}
	return nil
}
