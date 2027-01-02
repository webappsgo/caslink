package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

func writeRestoredFile(path string, source io.Reader, size int64, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return fmt.Errorf("create %q: %w", path, err)
	}
	if _, err := io.CopyN(file, source, size); err != nil {
		_ = file.Close()
		return fmt.Errorf("write %q: %w", path, err)
	}
	if err := file.Chmod(mode); err != nil {
		_ = file.Close()
		return fmt.Errorf("set mode on %q: %w", path, err)
	}
	if err := file.Close(); err != nil {
		return err
	}
	return nil
}

func rewriteRestoredExternalTLS(stageDir, targetDir string, present map[string]bool) error {
	settings, err := loadBackupSettings(stageDir)
	if err != nil {
		return err
	}
	files := []string{filepath.Join(stageDir, "server.yml")}
	entries, err := os.ReadDir(filepath.Join(stageDir, "server.d"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() && (strings.HasSuffix(entry.Name(), ".yml") || strings.HasSuffix(entry.Name(), ".yaml")) {
			files = append(files, filepath.Join(stageDir, "server.d", entry.Name()))
		}
	}
	for _, path := range files {
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil || len(document.Content) == 0 {
			continue
		}
		ssl := backupYAMLChild(document.Content[0], "ssl")
		if ssl == nil || ssl.Kind != yaml.MappingNode {
			continue
		}
		changed := false
		for _, name := range []string{"cert.pem", "key.pem"} {
			field := strings.TrimSuffix(name, ".pem")
			value := backupYAMLChild(ssl, field)
			if value == nil || value.Kind != yaml.ScalarNode || value.Value == "" {
				continue
			}
			stagePath := filepath.Join(stageDir, "ssl", name)
			expected := backupSetting(settings, "ssl", field)
			if !present[name] {
				expected = stagePath
			}
			if expected == "" || filepath.Clean(value.Value) != filepath.Clean(expected) {
				continue
			}
			value.Value = filepath.Join(targetDir, "ssl", name)
			value.Tag = "!!str"
			value.Style = yaml.DoubleQuotedStyle
			changed = true
		}
		if !changed {
			continue
		}
		encoded, err := yaml.Marshal(&document)
		if err != nil {
			return err
		}
		if err := os.WriteFile(path, encoded, 0600); err != nil {
			return err
		}
	}
	return nil
}

func backupYAMLChild(node *yaml.Node, name string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == name {
			return node.Content[index+1]
		}
	}
	return nil
}

func includeBackupDataPath(path string, includeAll bool) bool {
	if path == "db/server.db" || path == "db/users.db" {
		return true
	}
	if includeAll {
		return true
	}
	return path == "assets" || strings.HasPrefix(path, "assets/")
}

func addBackupFile(files map[string][]byte, entries *[]FileEntry, sourcePath, archivePath string) error {
	if _, exists := files[archivePath]; exists {
		return nil
	}
	data, err := os.ReadFile(sourcePath)
	if err != nil {
		return err
	}
	info, err := os.Stat(sourcePath)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(data)
	files[archivePath] = data
	*entries = append(*entries, FileEntry{Path: archivePath, Size: int64(len(data)), MTime: info.ModTime().Unix(), SHA256: hex.EncodeToString(digest[:])})
	return nil
}

func referencedTLSFiles(configDir string) (map[string]string, map[string]string, error) {
	settings, err := loadBackupSettings(configDir)
	if err != nil {
		return nil, nil, err
	}
	connection := map[string]string{}
	for _, name := range []string{
		backupSetting(settings, "db", "ssl_ca"), backupSetting(settings, "db", "ssl_cert"), backupSetting(settings, "db", "ssl_key"),
		backupSetting(settings, "cache", "tls_ca"), backupSetting(settings, "cache", "tls_cert"), backupSetting(settings, "cache", "tls_key"),
	} {
		if name == "" {
			continue
		}
		path, err := resolveConfigSSLFile(configDir, name)
		if err != nil {
			return nil, nil, err
		}
		rel, err := filepath.Rel(filepath.Join(configDir, "ssl"), path)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil, nil, errors.New("connection TLS file is outside config ssl directory")
		}
		connection[path] = filepath.ToSlash(filepath.Join("config", "ssl", rel))
	}
	for _, key := range []string{"tls_ca_file", "tls_client_cert_file", "tls_client_key_file"} {
		name := backupSetting(settings, "log", "syslog", key)
		if name == "" {
			continue
		}
		if filepath.IsAbs(name) || filepath.Clean(name) != name || strings.Contains(name, "..") {
			return nil, nil, fmt.Errorf("syslog %s must name a file under config ssl", key)
		}
		path, err := resolveConfigSSLFile(configDir, name)
		if err != nil {
			return nil, nil, err
		}
		rel, err := filepath.Rel(filepath.Join(configDir, "ssl"), path)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil, nil, errors.New("syslog TLS file is outside config ssl directory")
		}
		connection[path] = filepath.ToSlash(filepath.Join("config", "ssl", rel))
	}
	external := map[string]string{}
	for key, archiveName := range map[string]string{"cert": "ssl-external/cert.pem", "key": "ssl-external/key.pem"} {
		name := backupSetting(settings, "ssl", key)
		if name == "" {
			continue
		}
		path := name
		if !filepath.IsAbs(path) {
			path = filepath.Join(configDir, path)
		}
		path, err = filepath.Abs(path)
		if err != nil {
			return nil, nil, err
		}
		sslDir, err := filepath.Abs(filepath.Join(configDir, "ssl"))
		if err != nil {
			return nil, nil, err
		}
		rel, relErr := filepath.Rel(sslDir, path)
		if relErr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			return nil, nil, fmt.Errorf("external SSL %s file is not a regular file", key)
		}
		external[path] = archiveName
	}
	return connection, external, nil
}

func loadBackupSettings(configDir string) (map[string]any, error) {
	root := map[string]any{}
	paths := []string{filepath.Join(configDir, "server.yml")}
	entries, err := os.ReadDir(filepath.Join(configDir, "server.d"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var regular, cluster []string
	for _, entry := range entries {
		if entry.IsDir() || (!strings.HasSuffix(entry.Name(), ".yml") && !strings.HasSuffix(entry.Name(), ".yaml")) {
			continue
		}
		path := filepath.Join(configDir, "server.d", entry.Name())
		if entry.Name() == "cluster.yml" {
			cluster = append(cluster, path)
		} else {
			regular = append(regular, path)
		}
	}
	sort.Strings(regular)
	sort.Strings(cluster)
	paths = append(paths, regular...)
	paths = append(paths, cluster...)
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		layer := map[string]any{}
		if err := yaml.Unmarshal(data, &layer); err != nil {
			return nil, fmt.Errorf("parse %s: %w", filepath.Base(path), err)
		}
		mergeBackupSettings(root, layer)
	}
	return root, nil
}

func mergeBackupSettings(dst, src map[string]any) {
	for key, value := range src {
		if child, ok := value.(map[string]any); ok {
			current, _ := dst[key].(map[string]any)
			if current == nil {
				current = map[string]any{}
				dst[key] = current
			}
			mergeBackupSettings(current, child)
			continue
		}
		dst[key] = value
	}
}

func backupSetting(root map[string]any, path ...string) string {
	var current any = root
	for _, key := range path {
		mapping, ok := current.(map[string]any)
		if !ok {
			return ""
		}
		current = mapping[key]
	}
	value, _ := current.(string)
	return strings.TrimSpace(value)
}

func resolveConfigSSLFile(configDir, name string) (string, error) {
	base := filepath.Join(configDir, "ssl")
	path := name
	if !filepath.IsAbs(path) {
		path = filepath.Join(base, path)
	}
	root, err := filepath.EvalSymlinks(base)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(root, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("TLS file is outside config ssl directory")
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("TLS file is not a regular file")
	}
	return resolved, nil
}
