package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

const maxAreaFileSize = 4 << 20

const serverConfigHeader = "# Base configuration. Files in server.d/ override it, credentials are in secrets.yml; see docs/configuration.md.\n"

// SetServerValue writes one nested setting to the file that supplies it.
func SetServerValue(configDir string, keys []string, value any) error {
	if len(keys) == 0 {
		return errors.New("server configuration key path is empty")
	}
	for _, key := range keys {
		if strings.TrimSpace(key) == "" || strings.ContainsAny(key, "/\\") {
			return errors.New("invalid server configuration key")
		}
	}
	return SetConfigValues(configDir, map[string]any{strings.Join(keys, "."): value})
}

// SetDropInValue writes one nested setting to a named YAML area file.
func SetDropInValue(configDir, filename string, keys []string, value any) error {
	for _, key := range keys {
		if strings.TrimSpace(key) == "" || strings.ContainsAny(key, "./\\") {
			return errors.New("invalid configuration area key")
		}
	}
	return SetDropInValues(configDir, filename, map[string]any{strings.Join(keys, "."): value})
}

// SetDropInValues atomically writes multiple nested settings to one YAML area file.
func SetDropInValues(configDir, filename string, values map[string]any) error {
	if filepath.Base(filename) != filename || strings.ContainsAny(filename, "/\\") || strings.HasPrefix(filename, ".") || (!strings.HasSuffix(filename, ".yml") && !strings.HasSuffix(filename, ".yaml")) {
		return errors.New("invalid configuration area filename")
	}
	return SetConfigValues(configDir, values)
}

// SetConfigValues writes each setting to the file that currently supplies it.
func SetConfigValues(configDir string, values map[string]any) error {
	if len(values) == 0 {
		return errors.New("configuration values are empty")
	}
	grouped := make(map[string]map[string]any)
	for path := range values {
		keys := strings.Split(path, ".")
		for _, key := range keys {
			if strings.TrimSpace(key) == "" || strings.ContainsAny(key, "/\\") {
				return errors.New("invalid configuration key")
			}
		}
		if containsConfigCredential(path, values[path]) {
			return fmt.Errorf("credential setting %q must be stored in secrets.yml", path)
		}
		source, err := configValueSource(configDir, path)
		if err != nil {
			return err
		}
		if grouped[source] == nil {
			grouped[source] = make(map[string]any)
		}
		grouped[source][path] = values[path]
	}
	for path, settings := range grouped {
		if err := writeConfigValues(path, settings); err != nil {
			return err
		}
	}
	return nil
}

func containsConfigCredential(path string, value any) bool {
	if (path == "db.url" || path == "cache.url") && IsConnectionURLSecret(fmt.Sprint(value)) {
		return true
	}
	if isConfigCredentialPath(path) {
		return credentialValuePresent(value)
	}
	data, err := yaml.Marshal(value)
	if err != nil {
		return false
	}
	var node yaml.Node
	if yaml.Unmarshal(data, &node) != nil || len(node.Content) == 0 {
		return false
	}
	return yamlNodeHasCredential(path, node.Content[0])
}

func yamlNodeHasCredential(path string, node *yaml.Node) bool {
	switch node.Kind {
	case yaml.MappingNode:
		for index := 0; index+1 < len(node.Content); index += 2 {
			childPath := path + "." + node.Content[index].Value
			if (isConfigCredentialPath(childPath) && yamlNodeCredentialPresent(node.Content[index+1])) || yamlNodeHasCredential(childPath, node.Content[index+1]) {
				return true
			}
		}
	case yaml.SequenceNode:
		for _, child := range node.Content {
			if yamlNodeHasCredential(path+"[]", child) {
				return true
			}
		}
	}
	return false
}

func credentialValuePresent(value any) bool {
	if value == nil {
		return false
	}
	if text, ok := value.(string); ok {
		return strings.TrimSpace(text) != ""
	}
	return true
}

func yamlNodeCredentialPresent(node *yaml.Node) bool {
	switch node.Kind {
	case yaml.ScalarNode:
		return node.Tag != "!!null" && strings.TrimSpace(node.Value) != ""
	case yaml.SequenceNode, yaml.MappingNode:
		return len(node.Content) != 0
	default:
		return false
	}
}

func isConfigCredentialPath(path string) bool {
	if _, ok := map[string]struct{}{
		"server.token":                                         {},
		"metrics.prometheus.token":                             {},
		"metrics.grafana.token":                                {},
		"metrics.loki.token.pull":                              {},
		"security.encryption_key":                              {},
		"security.encryption_key_version":                      {},
		"notify.email.smtp_password":                           {},
		"cache.password":                                       {},
		"builds.egress_proxy_token":                            {},
		"page.contact.captcha_secret_key":                      {},
		"backup.encryption.password":                           {},
		"auth.oidc.providers[].client_secret":                  {},
		"auth.ldap.providers[].bind_password":                  {},
		"auth.saml.providers[].sp_private_key_pem":             {},
		"auth.saml.providers[].sp_private_key_pem_next":        {},
		"server.notifications.email.smtp.password":             {},
		"server.cache.password":                                {},
		"server.builds.egress_proxy_token":                     {},
		"db.password":                                          {},
		"db.token":                                             {},
		"server.pages.contact.captcha_secret_key":              {},
		"ssl.letsencrypt.dns_credentials":                      {},
		"data.cve.api_key":                                     {},
		"server.backup.encryption_password":                    {},
		"server.auth.oidc.providers[].client_secret":           {},
		"server.auth.ldap.providers[].bind_password":           {},
		"server.auth.saml.providers[].sp_private_key_pem":      {},
		"server.auth.saml.providers[].sp_private_key_pem_next": {},
	}[path]; ok {
		return true
	}
	if strings.HasPrefix(path, "server.metrics.auth.tokens.") || strings.HasPrefix(path, "metrics.prometheus.token") || strings.HasPrefix(path, "metrics.grafana.token") || strings.HasPrefix(path, "metrics.loki.token.") {
		return true
	}
	if strings.HasPrefix(path, "server.logs.remote.loki.auth.") {
		return true
	}
	if strings.HasPrefix(path, "server.contact.") && strings.Contains(path, ".webhooks.") && (strings.HasSuffix(path, ".url") || strings.HasSuffix(path, "_secret")) {
		return true
	}
	if strings.HasSuffix(path, ".url") && strings.Contains(path, ".webhooks.") {
		return true
	}
	return false
}

func configValueSource(configDir, key string) (string, error) {
	dropIns := loadDropInFiles(configDir)
	for index := len(dropIns) - 1; index >= 0; index-- {
		path := dropIns[index]
		values, err := readConfigMap(path)
		if err != nil {
			continue
		}
		if _, exists := configPathValue(values, key); exists {
			if filepath.Base(path) == "cluster.yml" {
				return "", fmt.Errorf("shared configuration key %q must be changed through the cluster database", key)
			}
			return path, nil
		}
		if strings.HasPrefix(key, "metrics.") {
			if _, exists := configPathValue(values, "server."+key); exists {
				if filepath.Base(path) == "cluster.yml" {
					return "", fmt.Errorf("shared configuration key %q must be changed through the cluster database", key)
				}
				return path, nil
			}
		}
	}
	serverPath := filepath.Join(configDir, "server.yml")
	values, err := readConfigMap(serverPath)
	if err == nil {
		if _, exists := configPathValue(values, key); exists {
			return serverPath, nil
		}
		if strings.HasPrefix(key, "metrics.") {
			if _, exists := configPathValue(values, "server."+key); exists {
				return serverPath, nil
			}
		}
	}
	return serverPath, nil
}

func readConfigMap(path string) (map[string]any, error) {
	values, _, _, ok := loadConfigLayer(path, true)
	if !ok {
		return nil, errors.New("configuration file is unavailable")
	}
	normalizeMetricsLayer(values)
	configDir := filepath.Dir(path)
	files := append([]string{filepath.Join(configDir, "server.yml")}, loadDropInFiles(configDir)...)
	normalizeLegacyDatabaseLayer(values, databaseCanonicalDestinations(files))
	return values, nil
}

func writeConfigValues(path string, values map[string]any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create configuration directory for %s: %w", path, err)
	}
	info, statErr := os.Lstat(path)
	existed := statErr == nil
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("inspect configuration file %s: %w", path, statErr)
	}
	if existed && info.Mode()&os.ModeSymlink != 0 {
		if filepath.Base(filepath.Dir(path)) == "server.d" {
			return fmt.Errorf("configuration value is supplied by read-only symlink %s", path)
		}
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			return fmt.Errorf("resolve configuration file %s: %w", path, err)
		}
		path = resolved
		info, statErr = os.Stat(path)
		if statErr != nil {
			return fmt.Errorf("inspect resolved configuration file %s: %w", path, statErr)
		}
	}
	if statErr == nil && (!info.Mode().IsRegular() || info.Size() > maxAreaFileSize) {
		return fmt.Errorf("configuration file %s is not a safe regular file", path)
	}
	var document yaml.Node
	if existed {
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read configuration file %s: %w", path, err)
		}
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse configuration file %s: %w", path, err)
		}
	}
	if len(document.Content) == 0 {
		document.Kind = yaml.DocumentNode
		document.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}
	for key, value := range values {
		encoded, err := yaml.Marshal(value)
		if err != nil {
			return fmt.Errorf("encode configuration key %s: %w", key, err)
		}
		var replacement yaml.Node
		if err := yaml.Unmarshal(encoded, &replacement); err != nil || len(replacement.Content) == 0 {
			return fmt.Errorf("encode configuration key %s", key)
		}
		if err := setYAMLNodePath(document.Content[0], strings.Split(key, "."), replacement.Content[0]); err != nil {
			return fmt.Errorf("set configuration key %s: %w", key, err)
		}
	}
	data, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode configuration file %s: %w", path, err)
	}
	if !existed && filepath.Base(path) == "server.yml" {
		data = append([]byte(serverConfigHeader), data...)
	}
	if len(data) > maxAreaFileSize {
		return fmt.Errorf("configuration file %s exceeds the maximum size", path)
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary configuration file for %s: %w", path, err)
	}
	tempPath := temp.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if err := temp.Chmod(0600); err != nil {
		_ = temp.Close()
		return fmt.Errorf("secure temporary configuration file: %w", err)
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return fmt.Errorf("write temporary configuration file: %w", err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return fmt.Errorf("sync temporary configuration file: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close temporary configuration file: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		return fmt.Errorf("replace configuration file %s: %w", path, err)
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("open configuration directory for sync: %w", err)
	}
	if err := directory.Sync(); err != nil {
		_ = directory.Close()
		return fmt.Errorf("sync configuration directory: %w", err)
	}
	if err := directory.Close(); err != nil {
		return fmt.Errorf("close configuration directory: %w", err)
	}
	return nil
}

// ApplySecretsSnapshot atomically replaces the managed secrets.yml values while
// preserving comments and local-only encryption key material.
func ApplySecretsSnapshot(configDir string, values map[string]any, managedKeys []string) error {
	path := filepath.Join(configDir, "secrets.yml")
	info, statErr := os.Lstat(path)
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("inspect secrets file: %w", statErr)
	}
	if statErr == nil && (!info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > maxAreaFileSize) {
		return errors.New("secrets file is not a safe regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read secrets file: %w", err)
	}
	var document yaml.Node
	if len(data) > 0 {
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse secrets file: %w", err)
		}
	}
	if len(document.Content) == 0 {
		document.Kind = yaml.DocumentNode
		document.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}
	root := document.Content[0]
	for _, key := range managedKeys {
		if _, exists := values[key]; !exists {
			removeYAMLNodePath(root, strings.Split(key, "."))
		}
	}
	for key, value := range values {
		if strings.TrimSpace(key) == "" || strings.ContainsAny(key, "/\\") || strings.Contains(key, "..") {
			return errors.New("invalid shared secret key")
		}
		encoded, err := yaml.Marshal(value)
		if err != nil {
			return fmt.Errorf("encode secret key %s: %w", key, err)
		}
		var replacement yaml.Node
		if err := yaml.Unmarshal(encoded, &replacement); err != nil || len(replacement.Content) == 0 {
			return fmt.Errorf("encode secret key %s", key)
		}
		if err := setYAMLNodePath(root, strings.Split(key, "."), replacement.Content[0]); err != nil {
			return fmt.Errorf("set secret key %s: %w", key, err)
		}
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode secrets file: %w", err)
	}
	if len(encoded) > maxAreaFileSize {
		return errors.New("secrets file exceeds the maximum size")
	}
	if err := os.MkdirAll(configDir, 0700); err != nil {
		return fmt.Errorf("create configuration directory: %w", err)
	}
	temp, err := os.CreateTemp(configDir, ".secrets-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary secrets file: %w", err)
	}
	tempPath := temp.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if err := temp.Chmod(0600); err != nil {
		_ = temp.Close()
		return fmt.Errorf("secure temporary secrets file: %w", err)
	}
	if _, err := temp.Write(encoded); err != nil {
		_ = temp.Close()
		return fmt.Errorf("write temporary secrets file: %w", err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return fmt.Errorf("sync temporary secrets file: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close temporary secrets file: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		return fmt.Errorf("replace secrets file: %w", err)
	}
	directory, err := os.Open(configDir)
	if err != nil {
		return fmt.Errorf("open configuration directory: %w", err)
	}
	defer func() { _ = directory.Close() }()
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("sync configuration directory: %w", err)
	}
	return nil
}

func setYAMLNodePath(mapping *yaml.Node, keys []string, value *yaml.Node) error {
	if mapping.Kind != yaml.MappingNode || len(keys) == 0 {
		return errors.New("invalid configuration mapping")
	}
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value != keys[0] {
			continue
		}
		if len(keys) == 1 {
			previous := mapping.Content[index+1]
			value.HeadComment = previous.HeadComment
			value.LineComment = previous.LineComment
			value.FootComment = previous.FootComment
			mapping.Content[index+1] = value
			return nil
		}
		next := mapping.Content[index+1]
		if next.Kind != yaml.MappingNode {
			next = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", HeadComment: next.HeadComment, LineComment: next.LineComment, FootComment: next.FootComment}
			mapping.Content[index+1] = next
		}
		return setYAMLNodePath(next, keys[1:], value)
	}
	key := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: keys[0]}
	if len(keys) == 1 {
		mapping.Content = append(mapping.Content, key, value)
		return nil
	}
	next := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	if err := setYAMLNodePath(next, keys[1:], value); err != nil {
		return err
	}
	mapping.Content = append(mapping.Content, key, next)
	return nil
}

// DeleteDropInValue removes one nested setting from a YAML area file.
func DeleteDropInValue(configDir, filename string, keys []string) error {
	if filepath.Base(filename) != filename || strings.ContainsAny(filename, "/\\") || strings.HasPrefix(filename, ".") || (!strings.HasSuffix(filename, ".yml") && !strings.HasSuffix(filename, ".yaml")) {
		return errors.New("invalid configuration area filename")
	}
	if len(keys) == 0 {
		return errors.New("configuration area key path is empty")
	}
	for _, key := range keys {
		if strings.TrimSpace(key) == "" || strings.ContainsAny(key, "./\\") {
			return errors.New("invalid configuration area key")
		}
	}
	key := strings.Join(keys, ".")
	path, err := configValueSource(configDir, key)
	if err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect configuration file %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 && filepath.Base(filepath.Dir(path)) == "server.d" {
		return fmt.Errorf("configuration value is supplied by read-only symlink %s", path)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		path, err = filepath.EvalSymlinks(path)
		if err != nil {
			return fmt.Errorf("resolve configuration file: %w", err)
		}
	}
	info, err = os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxAreaFileSize {
		return fmt.Errorf("configuration file %s is not a safe regular file", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read configuration file %s: %w", path, err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return fmt.Errorf("parse configuration file %s: %w", path, err)
	}
	if len(document.Content) == 0 || !removeYAMLNodePath(document.Content[0], keys) {
		return nil
	}
	if document.Content[0].Kind == yaml.MappingNode && len(document.Content[0].Content) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove empty configuration file %s: %w", path, err)
		}
		return nil
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode configuration file %s: %w", path, err)
	}
	if len(encoded) > maxAreaFileSize {
		return fmt.Errorf("configuration file %s exceeds the maximum size", path)
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary configuration file for %s: %w", path, err)
	}
	tempPath := temp.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if err := temp.Chmod(0600); err != nil {
		_ = temp.Close()
		return fmt.Errorf("secure temporary configuration area file: %w", err)
	}
	if _, err := temp.Write(encoded); err != nil {
		_ = temp.Close()
		return fmt.Errorf("write temporary configuration area file: %w", err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return fmt.Errorf("sync temporary configuration file: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close temporary configuration area file: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		return fmt.Errorf("replace configuration file %s: %w", path, err)
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("open configuration directory for sync: %w", err)
	}
	if err := directory.Sync(); err != nil {
		_ = directory.Close()
		return fmt.Errorf("sync configuration directory: %w", err)
	}
	if err := directory.Close(); err != nil {
		return fmt.Errorf("close configuration directory: %w", err)
	}
	return nil
}

func removeYAMLNodePath(mapping *yaml.Node, keys []string) bool {
	if mapping.Kind != yaml.MappingNode || len(keys) == 0 {
		return false
	}
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value != keys[0] {
			continue
		}
		if len(keys) == 1 {
			mapping.Content = append(mapping.Content[:index], mapping.Content[index+2:]...)
			return true
		}
		if !removeYAMLNodePath(mapping.Content[index+1], keys[1:]) {
			return false
		}
		child := mapping.Content[index+1]
		if child.Kind == yaml.MappingNode && len(child.Content) == 0 {
			mapping.Content = append(mapping.Content[:index], mapping.Content[index+2:]...)
		}
		return true
	}
	return false
}

func setNestedAreaValue(root map[string]any, keys []string, value any) error {
	current := root
	for _, key := range keys[:len(keys)-1] {
		next, exists := current[key]
		if !exists {
			nested := make(map[string]any)
			current[key] = nested
			current = nested
			continue
		}
		nested, ok := next.(map[string]any)
		if !ok {
			return fmt.Errorf("configuration area key %q is not a mapping", key)
		}
		current = nested
	}
	current[keys[len(keys)-1]] = value
	return nil
}
