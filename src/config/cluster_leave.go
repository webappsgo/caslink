package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"gopkg.in/yaml.v3"
)

// BuildStandaloneSecrets builds a secrets.yml for a node leaving a cluster.
func BuildStandaloneSecrets(currentData []byte, shared map[string]any, oldKey []byte, newKey []byte, newKeyEncoded string) ([]byte, error) {
	if len(oldKey) != appcrypto.KeySize || len(newKey) != appcrypto.KeySize || strings.TrimSpace(newKeyEncoded) == "" {
		return nil, errors.New("standalone secret export requires valid old and new encryption keys")
	}
	decodedNewKey, err := appcrypto.DecodeKey(newKeyEncoded)
	if err != nil || !bytes.Equal(decodedNewKey, newKey) {
		return nil, errors.New("standalone secret export encryption key does not match its encoded value")
	}
	root := map[string]any{}
	if len(currentData) > 0 {
		if err := yaml.Unmarshal(currentData, &root); err != nil {
			return nil, fmt.Errorf("parse local secrets: %w", err)
		}
	}
	if root == nil {
		root = map[string]any{}
	}
	mergeMap(root, shared)
	deleteNested(root, []string{"server", "cluster"})
	for _, path := range [][]string{
		{"db", "password"}, {"db", "token"}, {"db", "url"},
		{"cache", "password"}, {"cache", "url"},
	} {
		deleteNested(root, path)
	}
	setNested(root, []string{"security", "encryption_key"}, newKeyEncoded)
	setNested(root, []string{"security", "encryption_key_version"}, 1)
	deleteNested(root, []string{"security", "encryption_key_rotated_at"})
	if _, err := reencryptStandaloneSecretValues(root, oldKey, newKey, nil); err != nil {
		return nil, err
	}
	data, err := yaml.Marshal(root)
	if err != nil {
		return nil, fmt.Errorf("encode standalone secrets: %w", err)
	}
	return data, nil
}

// ApplyStandaloneConfigurationWithFiles installs the verified SQLite
// configuration and staged shared files as one rollback-capable file update.
func ApplyStandaloneConfigurationWithFiles(configDir, dataDir string, secrets []byte, sharedFiles map[string][]byte) error {
	if strings.TrimSpace(configDir) == "" || strings.TrimSpace(dataDir) == "" {
		return errors.New("standalone configuration and data directories are required")
	}
	secretRoot := map[string]any{}
	if err := yaml.Unmarshal(secrets, &secretRoot); err != nil || secretRoot == nil {
		return errors.New("staged standalone secrets are invalid")
	}
	configPath := filepath.Join(configDir, "server.yml")
	configData, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("read local server configuration: %w", err)
	}
	root := map[string]any{}
	if err := yaml.Unmarshal(configData, &root); err != nil || root == nil {
		return errors.New("parse local server configuration")
	}
	if clusterData, exists := sharedFiles[filepath.ToSlash(filepath.Join("server.d", "cluster.yml"))]; exists {
		sharedConfig := map[string]any{}
		if err := yaml.Unmarshal(clusterData, &sharedConfig); err != nil || sharedConfig == nil {
			return errors.New("parse staged shared cluster configuration")
		}
		mergeMap(root, sharedConfig)
	}
	server, _ := root["server"].(map[string]any)
	if server == nil {
		server = map[string]any{}
		root["server"] = server
	}
	delete(server, "cluster")
	delete(server, "database")
	delete(server, "cache")
	root["db"] = map[string]any{"driver": "sqlite"}
	root["cache"] = map[string]any{"type": "memory"}
	configData, err = yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode standalone server configuration: %w", err)
	}
	updates := []clusterFileUpdate{
		{path: configPath, data: configData},
		{path: filepath.Join(configDir, "secrets.yml"), data: append([]byte(nil), secrets...)},
		{path: filepath.Join(configDir, "cluster-state"), data: []byte("standalone\n")},
		{path: filepath.Join(configDir, "server.d", "cluster.yml"), data: []byte("{}\n")},
	}
	for name, content := range sharedFiles {
		if name == filepath.ToSlash(filepath.Join("server.d", "cluster.yml")) {
			continue
		}
		clean := filepath.Clean(filepath.FromSlash(name))
		if filepath.IsAbs(name) || clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
			return errors.New("staged shared file path is invalid")
		}
		switch first := strings.Split(clean, string(filepath.Separator))[0]; first {
		case "assets":
			updates = append(updates, clusterFileUpdate{path: filepath.Join(dataDir, clean), data: append([]byte(nil), content...)})
		default:
			return fmt.Errorf("staged shared file %q has an unsupported destination", name)
		}
	}
	if err := commitClusterFiles(updates); err != nil {
		return fmt.Errorf("apply standalone configuration and shared files: %w", err)
	}
	return nil
}

// MarkClusterLeavePending keeps application routes in maintenance while a
// verified standalone export is waiting for its shared membership result.
func MarkClusterLeavePending(configDir string) error {
	return commitClusterFiles([]clusterFileUpdate{{path: filepath.Join(configDir, "cluster-state"), data: []byte("leave_pending\n")}})
}

// ClearClusterLeavePending restores cluster service after an interrupted leave
// whose shared membership row is still present.
func ClearClusterLeavePending(configDir string) error {
	return commitClusterFiles([]clusterFileUpdate{{path: filepath.Join(configDir, "cluster-state"), data: []byte("joined\n")}})
}

func deleteNested(root map[string]any, path []string) {
	if len(path) == 0 {
		return
	}
	deleteNestedAt(root, path)
}

func deleteNestedAt(current map[string]any, path []string) bool {
	if len(path) == 1 {
		delete(current, path[0])
	} else if next, ok := current[path[0]].(map[string]any); ok && deleteNestedAt(next, path[1:]) {
		delete(current, path[0])
	}
	return len(current) == 0
}

func reencryptStandaloneSecretValues(value any, oldKey, newKey []byte, path []string) (any, error) {
	switch item := value.(type) {
	case map[string]any:
		for key, nested := range item {
			if len(path) == 1 && path[0] == "security" && key == "encryption_key" {
				continue
			}
			updated, err := reencryptStandaloneSecretValues(nested, oldKey, newKey, append(path, key))
			if err != nil {
				return nil, err
			}
			item[key] = updated
		}
		return item, nil
	case []any:
		for index, nested := range item {
			updated, err := reencryptStandaloneSecretValues(nested, oldKey, newKey, append(path, fmt.Sprint(index)))
			if err != nil {
				return nil, err
			}
			item[index] = updated
		}
		return item, nil
	case string:
		plain := item
		if strings.HasPrefix(plain, secretValueEncryptionPrefix) {
			var err error
			plain, err = DecryptSecretValue(oldKey, plain)
			if err != nil {
				return nil, fmt.Errorf("decrypt local secret %s: %w", strings.Join(path, "."), err)
			}
		}
		ciphertext, err := EncryptSecretValue(newKey, plain)
		if err != nil {
			return nil, fmt.Errorf("encrypt standalone secret %s: %w", strings.Join(path, "."), err)
		}
		return ciphertext, nil
	}
	return value, nil
}
