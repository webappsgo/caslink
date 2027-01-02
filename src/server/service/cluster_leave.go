package service

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/paths"
	"github.com/webappsgo/caslink/src/server/store"
)

const clusterLeaveStageName = "cluster-leave-stage"

func (s *ClusterService) BeginClusterLeave() bool {
	s.leaveMu.Lock()
	defer s.leaveMu.Unlock()
	if s.leaveActive {
		return false
	}
	s.leaveActive = true
	return true
}

func (s *ClusterService) EndClusterLeave() {
	s.leaveMu.Lock()
	s.leaveActive = false
	s.leaveMu.Unlock()
}

func (s *ClusterService) ClusterLeaveActive() bool {
	s.leaveMu.Lock()
	defer s.leaveMu.Unlock()
	return s.leaveActive
}

type ClusterLeaveExport struct {
	StageDir string
	Exported []store.ClusterExportCount
	Excluded []ClusterLeaveExcluded
}

type ClusterLeaveExcluded struct {
	Table       string `json:"table"`
	Destination string `json:"destination"`
}

type clusterLeaveManifest struct {
	NodeID    string                     `json:"node_id"`
	Phase     string                     `json:"phase"`
	CreatedAt time.Time                  `json:"created_at"`
	Exported  []store.ClusterExportCount `json:"exported"`
}

// PrepareStandaloneExport creates and verifies a durable SQLite copy before
// the shared cluster membership can be changed.
func (s *ClusterService) PrepareStandaloneExport(ctx context.Context) (ClusterLeaveExport, error) {
	if s == nil || s.store == nil || s.configDir == "" || s.dataDir == "" || !s.store.ClusterEnabled() {
		return ClusterLeaveExport{}, errors.New("cluster leave export is unavailable")
	}
	stageDir := filepath.Join(s.dataDir, clusterLeaveStageName)
	if err := os.Mkdir(stageDir, 0700); err != nil {
		if errors.Is(err, os.ErrExist) {
			return ClusterLeaveExport{}, errors.New("a cluster leave export is already staged")
		}
		return ClusterLeaveExport{}, fmt.Errorf("create cluster leave stage: %w", err)
	}
	if err := os.Chmod(stageDir, 0700); err != nil {
		_ = os.RemoveAll(stageDir)
		return ClusterLeaveExport{}, fmt.Errorf("secure cluster leave stage: %w", err)
	}
	complete := false
	defer func() {
		if !complete {
			_ = os.RemoveAll(stageDir)
		}
	}()

	cfg, err := config.LoadServerConfigFromDir(s.configDir)
	if err != nil {
		return ClusterLeaveExport{}, fmt.Errorf("load current cluster configuration: %w", err)
	}
	oldKeyEncoded := cfg.Server.Security.RuntimeEncryptionKey()
	oldKey, err := appcrypto.DecodeKey(oldKeyEncoded)
	if err != nil {
		return ClusterLeaveExport{}, fmt.Errorf("load current cluster encryption key: %w", err)
	}
	newKeyEncoded, err := appcrypto.GenerateKey()
	if err != nil {
		return ClusterLeaveExport{}, fmt.Errorf("generate standalone encryption key: %w", err)
	}
	newKey, err := appcrypto.DecodeKey(newKeyEncoded)
	if err != nil {
		return ClusterLeaveExport{}, err
	}
	currentSecrets, err := os.ReadFile(filepath.Join(s.configDir, "secrets.yml"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return ClusterLeaveExport{}, fmt.Errorf("read local secrets: %w", err)
	}

	databaseDir := filepath.Join(stageDir, "db")
	if err := os.Mkdir(databaseDir, 0700); err != nil {
		return ClusterLeaveExport{}, fmt.Errorf("create standalone database stage: %w", err)
	}
	standaloneStore, err := store.OpenStoreWithConfig("sqlite", "", 0, filepath.Join(databaseDir, "server.db"), "", "", "", stageDir)
	if err != nil {
		return ClusterLeaveExport{}, fmt.Errorf("initialize standalone SQLite stage: %w", err)
	}
	exported, exportErr := s.store.ExportClusterSnapshot(ctx, standaloneStore, oldKey, newKey, func(snapshotCtx context.Context, snapshot *sql.Tx, dialect string) error {
		sharedSecrets, err := clusterLeaveSecretsFromSnapshot(snapshotCtx, snapshot, dialect, oldKey)
		if err != nil {
			return fmt.Errorf("export shared secrets: %w", err)
		}
		secretsData, err := config.BuildStandaloneSecrets(currentSecrets, sharedSecrets, oldKey, newKey, newKeyEncoded)
		if err != nil {
			return fmt.Errorf("prepare standalone secrets: %w", err)
		}
		if err := writeClusterLeaveStageFile(stageDir, "secrets.yml", secretsData); err != nil {
			return fmt.Errorf("stage standalone secrets: %w", err)
		}
		configValues, err := clusterLeaveConfigFromSnapshot(snapshotCtx, snapshot, dialect)
		if err != nil {
			return fmt.Errorf("read shared configuration: %w", err)
		}
		sharedFiles, err := config.BuildClusterSharedFiles(configValues)
		if err != nil {
			return fmt.Errorf("prepare shared configuration files: %w", err)
		}
		for name, contents := range sharedFiles {
			if err := writeClusterLeaveStageFile(stageDir, filepath.Join("files", filepath.FromSlash(name)), contents); err != nil {
				return fmt.Errorf("stage shared file %q: %w", name, err)
			}
		}
		return nil
	})
	closeErr := standaloneStore.Close()
	if exportErr != nil || closeErr != nil {
		return ClusterLeaveExport{}, errors.Join(fmt.Errorf("export shared database rows: %w", exportErr), closeErr)
	}
	manifest := clusterLeaveManifest{NodeID: s.LocalIdentity().ID, Phase: "prepared", CreatedAt: time.Now().UTC(), Exported: exported}
	if err := writeClusterLeaveManifest(stageDir, manifest); err != nil {
		return ClusterLeaveExport{}, fmt.Errorf("write cluster leave manifest: %w", err)
	}
	complete = true
	excluded := []ClusterLeaveExcluded{
		{Table: "srv_nodes", Destination: "none"},
		{Table: "srv_cluster_join_tokens", Destination: "none"},
		{Table: "srv_cluster_state", Destination: "none"},
		{Table: "srv_outbox", Destination: "none"},
		{Table: "srv_replica_acks", Destination: "none"},
		{Table: "srv_config", Destination: "file"},
		{Table: "srv_config_meta", Destination: "file"},
		{Table: "srv_secrets", Destination: "file"},
		{Table: "assets.{name}", Destination: "file"},
	}
	return ClusterLeaveExport{StageDir: stageDir, Exported: exported, Excluded: excluded}, nil
}

func clusterLeaveSecretsFromSnapshot(ctx context.Context, tx *sql.Tx, dialect string, oldKey []byte) (map[string]any, error) {
	query := `SELECT key,value_enc FROM ` + clusterLeaveTable(dialect, "srv_secrets") + ` ORDER BY key`
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	shared := make(map[string]any)
	for rows.Next() {
		var name, encrypted string
		if err := rows.Scan(&name, &encrypted); err != nil {
			return nil, err
		}
		if name == "security.encryption_key" {
			continue
		}
		plain, err := config.DecryptSecretValue(oldKey, encrypted)
		if err != nil {
			return nil, fmt.Errorf("decrypt secret %s: %w", name, err)
		}
		var value any
		if err := yaml.Unmarshal([]byte(plain), &value); err != nil {
			return nil, fmt.Errorf("decode secret %s: %w", name, err)
		}
		setBootstrapSecret(shared, name, value)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return shared, rows.Close()
}

func clusterLeaveConfigFromSnapshot(ctx context.Context, tx *sql.Tx, dialect string) (map[string]string, error) {
	query := `SELECT key,value FROM ` + clusterLeaveTable(dialect, "srv_config") + ` ORDER BY key`
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	values := make(map[string]string)
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return nil, err
		}
		values[key] = value
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return values, rows.Close()
}

func clusterLeaveTable(dialect, name string) string {
	switch dialect {
	case "sqlite":
		if name == "srv_config" {
			name = "config"
		}
		return `"` + name + `"`
	case "mysql", "mariadb":
		return "`" + name + "`"
	case "sqlserver", "mssql":
		return "[dbo].[" + name + "]"
	default:
		return `"` + name + `"`
	}
}

// MarkClusterLeaveRemovalStarted persists that the shared membership delete is
// about to run, allowing startup to distinguish it from a pruned node.
func (s *ClusterService) MarkClusterLeaveRemovalStarted() error {
	manifest, stageDir, err := s.readClusterLeaveManifest()
	if err != nil {
		return err
	}
	if manifest.NodeID != s.LocalIdentity().ID || manifest.Phase != "prepared" {
		return errors.New("cluster leave stage does not match the current node")
	}
	manifest.Phase = "removal_started"
	if err := writeClusterLeaveManifest(stageDir, manifest); err != nil {
		return err
	}
	return config.MarkClusterLeavePending(s.configDir)
}

// DiscardClusterLeaveStage removes only a prepared export whose membership
// operation failed before removing this node from the shared database.
func (s *ClusterService) DiscardClusterLeaveStage() error {
	_, stageDir, err := s.readClusterLeaveManifest()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return os.RemoveAll(stageDir)
}

// CompletePendingClusterLeave installs the staged standalone copy after the
// heartbeat confirms this node's shared membership row is gone.
func (s *ClusterService) CompletePendingClusterLeave() (bool, error) {
	manifest, stageDir, err := s.readClusterLeaveManifest()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if manifest.Phase != "removal_started" || manifest.NodeID != s.LocalIdentity().ID {
		return false, nil
	}
	if err := installClusterLeaveDatabases(stageDir, s.dataDir); err != nil {
		return false, err
	}
	if err := wipeClusterLeavePGPKey(s.configDir); err != nil {
		return false, err
	}
	secretsData, err := os.ReadFile(filepath.Join(stageDir, "secrets.yml"))
	if err != nil {
		return false, fmt.Errorf("read staged standalone secrets: %w", err)
	}
	sharedFiles, err := readClusterLeaveFiles(filepath.Join(stageDir, "files"))
	if err != nil {
		return false, err
	}
	if err := preserveClusterLeavePreviousDatabases(stageDir, s.dataDir, manifest); err != nil {
		return false, err
	}
	if err := config.ApplyStandaloneConfigurationWithFiles(s.configDir, s.dataDir, secretsData, sharedFiles); err != nil {
		return false, err
	}
	if err := os.RemoveAll(stageDir); err != nil {
		return false, fmt.Errorf("remove completed cluster leave stage: %w", err)
	}
	return true, nil
}

func (s *ClusterService) readClusterLeaveManifest() (clusterLeaveManifest, string, error) {
	stageDir := filepath.Join(s.dataDir, clusterLeaveStageName)
	data, err := os.ReadFile(filepath.Join(stageDir, "manifest.json"))
	if err != nil {
		return clusterLeaveManifest{}, stageDir, err
	}
	var manifest clusterLeaveManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return clusterLeaveManifest{}, stageDir, fmt.Errorf("parse cluster leave manifest: %w", err)
	}
	return manifest, stageDir, nil
}

func writeClusterLeaveManifest(stageDir string, manifest clusterLeaveManifest) error {
	data, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	return writeClusterLeaveStageFile(stageDir, "manifest.json", append(data, '\n'))
}

func writeClusterLeaveStageFile(stageDir, relative string, contents []byte) error {
	clean := filepath.Clean(relative)
	if filepath.IsAbs(relative) || clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return errors.New("cluster leave stage path is invalid")
	}
	path := filepath.Join(stageDir, clean)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(contents); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func readClusterLeaveFiles(root string) (map[string][]byte, error) {
	files := make(map[string][]byte)
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			return errors.New("cluster leave stage contains a non-regular shared file")
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files[filepath.ToSlash(relative)] = data
		return nil
	})
	if errors.Is(err, os.ErrNotExist) {
		return files, nil
	}
	return files, err
}

func installClusterLeaveDatabases(stageDir, dataDir string) error {
	stagedDBDir := filepath.Join(stageDir, "db")
	databaseDir := paths.GetDatabaseDir(dataDir)
	if err := os.MkdirAll(databaseDir, 0700); err != nil {
		return err
	}
	for _, name := range []string{"server.db", "users.db"} {
		source := filepath.Join(stagedDBDir, name)
		destination := filepath.Join(databaseDir, name)
		if err := copyClusterLeaveDatabase(source, destination, filepath.Join(stageDir, "previous-"+name)); err != nil {
			return fmt.Errorf("install standalone %s: %w", name, err)
		}
	}
	return nil
}

func copyClusterLeaveDatabase(source, destination, previous string) error {
	sourceFile, err := os.Open(source)
	if err != nil {
		return err
	}
	defer func() { _ = sourceFile.Close() }()
	stagedHash, err := hashClusterLeaveFile(sourceFile)
	if err != nil {
		return err
	}
	if existing, err := os.Open(destination); err == nil {
		existingHash, hashErr := hashClusterLeaveFile(existing)
		_ = existing.Close()
		if hashErr != nil {
			return hashErr
		}
		if existingHash == stagedHash {
			return nil
		}
		if _, err := os.Stat(previous); errors.Is(err, os.ErrNotExist) {
			if err := os.Rename(destination, previous); err != nil {
				return err
			}
		} else {
			return errors.New("standalone database changed during leave recovery")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if _, err := sourceFile.Seek(0, io.SeekStart); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(destination), ".cluster-leave-*.tmp")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		_ = os.Remove(temporaryPath)
		return err
	}
	if _, err := io.Copy(temporary, sourceFile); err != nil {
		_ = temporary.Close()
		_ = os.Remove(temporaryPath)
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		_ = os.Remove(temporaryPath)
		return err
	}
	if err := temporary.Close(); err != nil {
		_ = os.Remove(temporaryPath)
		return err
	}
	if err := os.Rename(temporaryPath, destination); err != nil {
		_ = os.Remove(temporaryPath)
		return err
	}
	directory, err := os.Open(filepath.Dir(destination))
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	return directory.Sync()
}

func hashClusterLeaveFile(file *os.File) ([32]byte, error) {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return [32]byte{}, err
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return [32]byte{}, err
	}
	var result [32]byte
	copy(result[:], hash.Sum(nil))
	return result, nil
}

func preserveClusterLeavePreviousDatabases(stageDir, dataDir string, manifest clusterLeaveManifest) error {
	databaseDir := paths.GetDatabaseDir(dataDir)
	archiveDir := filepath.Join(databaseDir, "cluster-leave-previous")
	for _, name := range []string{"server.db", "users.db"} {
		previous := filepath.Join(stageDir, "previous-"+name)
		if _, err := os.Stat(previous); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		if err := os.MkdirAll(archiveDir, 0700); err != nil {
			return err
		}
		target := filepath.Join(archiveDir, manifest.CreatedAt.UTC().Format("20060102T150405Z")+"-"+name)
		if err := os.Rename(previous, target); err != nil {
			return err
		}
	}
	return nil
}

func wipeClusterLeavePGPKey(configDir string) error {
	path := filepath.Join(configDir, "security", "pgp.priv.asc.enc")
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove cluster PGP private key: %w", err)
	}
	return nil
}
