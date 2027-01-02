package config

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/webappsgo/caslink/src/common/crypto"
)

var nativePasswordPattern = regexp.MustCompile(`(?i)(?:^|[;\s])(?:password|pwd)\s*=\s*([^;\s]+)`)

var operatorSecretPaths = [][]string{
	{"server", "operator_token"},
	{"security", "encryption_key"},
	{"security", "encryption_key_version"},
	{"security", "encryption_key_rotated_at"},
	{"notify", "email", "smtp", "password"},
	{"db", "password"}, {"db", "token"},
	{"db", "cache", "password"},
	{"builds", "egress_proxy_token"},
	{"page", "contact", "captcha", "secret_key"},
	{"backup", "encryption", "password"},
	{"metric", "prometheus", "token"}, {"metric", "grafana", "token"},
	{"metric", "loki", "status_token"}, {"metric", "loki", "push_token"},
	{"metric", "loki", "user"}, {"metric", "loki", "password"},
	{"agents", "signing_key"},
}

// moveOperatorSetSecrets moves hand-written credentials into secrets.yml before
// configuration merging. Source files that cannot be rewritten remain active.
func moveOperatorSetSecrets(configDir string) error {
	secretPath := filepath.Join(configDir, "secrets.yml")
	secretRoot := map[string]any{}
	if data, err := os.ReadFile(secretPath); err == nil {
		if err := yaml.Unmarshal(data, &secretRoot); err != nil {
			return nil
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read secrets file: %w", err)
	}
	secretChanged := false
	paths := append([]string{filepath.Join(configDir, "server.yml")}, loadDropInFiles(configDir)...)
	for _, sourcePath := range paths {
		info, err := os.Lstat(sourcePath)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect configuration source %s: %w", sourcePath, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if filepath.Base(sourcePath) == "server.yml" {
				resolved, resolveErr := filepath.EvalSymlinks(sourcePath)
				if resolveErr != nil {
					return fmt.Errorf("resolve base configuration source %s: %w", sourcePath, resolveErr)
				}
				sourcePath = resolved
				info, err = os.Lstat(sourcePath)
				if err != nil {
					return fmt.Errorf("inspect resolved base configuration source: %w", err)
				}
			} else {
				warnUnmovedSecrets(sourcePath)
				continue
			}
		}
		if info.Mode().Perm()&0200 == 0 {
			warnUnmovedSecrets(sourcePath)
			continue
		}
		data, err := os.ReadFile(sourcePath)
		if err != nil {
			return fmt.Errorf("read configuration source %s: %w", sourcePath, err)
		}
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil || len(document.Content) == 0 {
			continue
		}
		root := document.Content[0]
		urlChanged, urlSecretChanged, err := normalizeLibSQLURLToken(root, secretRoot)
		if err != nil {
			return fmt.Errorf("normalize libSQL URL credential in %s: %w", sourcePath, err)
		}
		secretChanged = secretChanged || urlSecretChanged
		providerChanged := extractAuthProviderSecrets(root, secretRoot)
		if providerChanged {
			secretChanged = true
		}
		secretPaths := append([][]string(nil), operatorSecretPaths...)
		secretPaths = append(secretPaths, [][]string{{"db", "url"}, {"db", "cache", "url"}}...)
		collectDynamicSecretPaths(root, nil, &secretPaths)
		changed := providerChanged || urlChanged
		for _, keyPath := range secretPaths {
			valueNode := yamlPathNode(root, keyPath)
			if valueNode == nil || !operatorSecretValue(keyPath, valueNode) {
				continue
			}
			value := nodeValue(valueNode)
			if value == nil {
				continue
			}
			key := strings.Join(keyPath, ".")
			if !operatorSecretDestinationExists(secretRoot, keyPath) {
				setNested(secretRoot, keyPath, value)
				secretChanged = true
			}
			removeYAMLConfigPath(root, keyPath)
			changed = true
			if strings.HasPrefix(key, "ssl.letsencrypt.dns.credentials.") && !strings.HasPrefix(fmt.Sprint(value), "${") && !strings.HasPrefix(fmt.Sprint(value), secretValueEncryptionPrefix) {
				encryptionKey, _ := nestedValue(secretRoot, []string{"security", "encryption_key"}).(string)
				decodedKey, keyErr := crypto.DecodeKey(encryptionKey)
				if keyErr != nil {
					return fmt.Errorf("cannot move plaintext DNS credential %s from %s: stored encryption key is unavailable", key, sourcePath)
				}
				encrypted, encryptErr := EncryptSecretValue(decodedKey, fmt.Sprint(value))
				if encryptErr != nil {
					return fmt.Errorf("cannot encrypt DNS credential %s from %s", key, sourcePath)
				}
				setNested(secretRoot, keyPath, encrypted)
				secretChanged = true
			}
		}
		if !changed {
			continue
		}
		if secretChanged {
			if err := writePrivateYAML(secretPath, secretRoot); err != nil {
				return fmt.Errorf("write moved credentials to secrets.yml: %w", err)
			}
			secretChanged = false
		}
		backupPath := sourcePath + ".bak"
		if err := os.WriteFile(backupPath, data, 0600); err != nil {
			return fmt.Errorf("back up configuration source %s: %w", sourcePath, err)
		}
		if err := os.Chmod(backupPath, 0600); err != nil {
			return fmt.Errorf("secure configuration backup %s: %w", backupPath, err)
		}
		updated, err := yaml.Marshal(&document)
		if err != nil {
			return fmt.Errorf("encode configuration source %s: %w", sourcePath, err)
		}
		if len(root.Content) == 0 {
			var leadingComments []string
			for _, line := range strings.Split(string(data), "\n") {
				trimmed := strings.TrimSpace(line)
				if trimmed == "" && len(leadingComments) > 0 {
					leadingComments = append(leadingComments, line)
					continue
				}
				if strings.HasPrefix(trimmed, "#") {
					leadingComments = append(leadingComments, line)
					continue
				}
				break
			}
			if len(leadingComments) > 0 {
				updated = []byte(strings.Join(leadingComments, "\n") + "\n")
			}
		}
		writePath := sourcePath
		if resolved, resolveErr := filepath.EvalSymlinks(sourcePath); resolveErr == nil {
			writePath = resolved
		}
		if err := atomicWriteConfigFile(writePath, updated); err != nil {
			return fmt.Errorf("rewrite configuration source %s: %w", sourcePath, err)
		}
	}
	return nil
}

func collectDynamicSecretPaths(node *yaml.Node, prefix []string, result *[][]string) {
	if node.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key := node.Content[index].Value
		path := append(append([]string(nil), prefix...), key)
		value := node.Content[index+1]
		if len(path) == 4 && path[0] == "db" && path[1] == "cluster" && (path[3] == "password" || path[3] == "token" || path[3] == "url") {
			*result = append(*result, path)
		}
		if len(path) == 5 && path[0] == "ssl" && path[1] == "letsencrypt" && path[2] == "dns" && path[3] == "credentials" && key != "DNSUPDATE_TSIG_FILE" {
			*result = append(*result, path)
		}
		if len(path) == 4 && path[0] == "contact" && path[2] == "webhooks" && value.Kind == yaml.ScalarNode && strings.TrimSpace(value.Value) != "" {
			*result = append(*result, path)
		}
		if len(path) == 3 && path[0] == "webhooks" && key == "secret" {
			*result = append(*result, path)
		}
		if value.Kind == yaml.MappingNode {
			collectDynamicSecretPaths(value, path, result)
		}
	}
}

func extractAuthProviderSecrets(root *yaml.Node, secretRoot map[string]any) bool {
	changed := false
	for _, providerGroup := range []struct {
		path  []string
		field string
	}{
		{[]string{"auth", "ldap", "providers"}, "bind_password"},
		{[]string{"auth", "oidc", "providers"}, "client_secret"},
		{[]string{"auth", "saml", "providers"}, "sp_private_key_pem"},
		{[]string{"auth", "saml", "providers"}, "sp_private_key_pem_next"},
	} {
		sequence := yamlPathNode(root, providerGroup.path)
		if sequence == nil || sequence.Kind != yaml.SequenceNode {
			continue
		}
		for _, provider := range sequence.Content {
			if provider.Kind != yaml.MappingNode {
				continue
			}
			nameNode := yamlPathNode(provider, []string{"name"})
			secretNode := yamlPathNode(provider, []string{providerGroup.field})
			if nameNode == nil || secretNode == nil || secretNode.Kind != yaml.ScalarNode || strings.TrimSpace(secretNode.Value) == "" {
				continue
			}
			name := nameNode.Value
			if !hasProviderSecret(secretRoot, providerGroup.path, name, providerGroup.field) {
				putProviderSecret(secretRoot, providerGroup.path, name, providerGroup.field, nodeValue(secretNode))
				changed = true
			}
			removeYAMLConfigPath(provider, []string{providerGroup.field})
		}
	}
	return changed
}

func hasProviderSecret(root map[string]any, path []string, name, field string) bool {
	value, _ := nestedValue(root, path).([]any)
	for _, item := range value {
		provider, _ := item.(map[string]any)
		if provider["name"] == name && provider[field] != nil {
			return true
		}
	}
	return false
}

func putProviderSecret(root map[string]any, path []string, name, field string, value any) {
	providers, _ := nestedValue(root, path).([]any)
	for index, item := range providers {
		provider, _ := item.(map[string]any)
		if provider["name"] == name {
			provider[field] = value
			providers[index] = provider
			setNested(root, path, providers)
			return
		}
	}
	providers = append(providers, map[string]any{"name": name, field: value})
	setNested(root, path, providers)
}

func operatorSecretValue(path []string, node *yaml.Node) bool {
	if strings.HasSuffix(strings.Join(path, "."), ".url") {
		return operatorURL(node)
	}
	return node.Kind == yaml.ScalarNode && strings.TrimSpace(node.Value) != ""
}

func operatorURL(node *yaml.Node) bool {
	if node.Kind != yaml.ScalarNode || strings.TrimSpace(node.Value) == "" {
		return false
	}
	raw := strings.TrimSpace(node.Value)
	if nativePasswordPattern.MatchString(raw) {
		return true
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.User != nil {
		if password, present := u.User.Password(); present && password != "" {
			return true
		}
	}
	for key, values := range u.Query() {
		switch strings.ToLower(key) {
		case "password", "pwd", "token", "authtoken", "auth_token", "jwt":
			for _, value := range values {
				if value != "" {
					return true
				}
			}
		}
	}
	return false
}

func yamlPathNode(root *yaml.Node, path []string) *yaml.Node {
	node := root
	for _, key := range path {
		if node.Kind != yaml.MappingNode {
			return nil
		}
		found := false
		for index := 0; index+1 < len(node.Content); index += 2 {
			if node.Content[index].Value == key {
				node = node.Content[index+1]
				found = true
				break
			}
		}
		if !found {
			return nil
		}
	}
	return node
}

func nodeValue(node *yaml.Node) any {
	var value any
	if node.Decode(&value) != nil {
		return nil
	}
	return value
}

func operatorSecretDestinationExists(root map[string]any, path []string) bool {
	value := nestedValue(root, path)
	if value == nil {
		return false
	}
	if text, ok := value.(string); ok {
		return strings.TrimSpace(text) != ""
	}
	return true
}

func warnUnmovedSecrets(path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var root map[string]any
	if yaml.Unmarshal(data, &root) != nil {
		return
	}
	var paths [][]string
	collectDynamicSecretMapPaths(root, nil, &paths)
	for _, keyPath := range append(operatorSecretPaths, paths...) {
		if value := nestedValue(root, keyPath); value != nil && strings.TrimSpace(fmt.Sprint(value)) != "" {
			fmt.Fprintf(os.Stderr, "config: warning: credential %s in %s remains in its read-only source\n", strings.Join(keyPath, "."), path)
		}
	}
	for _, name := range []string{"ldap", "oidc", "saml"} {
		providers, _ := nestedValue(root, []string{"auth", name, "providers"}).([]any)
		var fields []string
		switch name {
		case "ldap":
			fields = []string{"bind_password"}
		case "oidc":
			fields = []string{"client_secret"}
		case "saml":
			fields = []string{"sp_private_key_pem", "sp_private_key_pem_next"}
		}
		for _, raw := range providers {
			provider, _ := raw.(map[string]any)
			providerName := fmt.Sprint(provider["name"])
			for _, field := range fields {
				if value := provider[field]; value != nil && strings.TrimSpace(fmt.Sprint(value)) != "" {
					fmt.Fprintf(os.Stderr, "config: warning: credential auth.%s.providers[%s].%s in %s remains in its read-only source\n", name, providerName, field, path)
				}
			}
		}
	}
}

func collectDynamicSecretMapPaths(node map[string]any, prefix []string, result *[][]string) {
	for key, raw := range node {
		path := append(append([]string(nil), prefix...), key)
		if len(path) == 4 && path[0] == "db" && path[1] == "cluster" && (key == "password" || key == "token" || key == "url") {
			*result = append(*result, path)
		}
		if len(path) == 5 && path[0] == "ssl" && path[1] == "letsencrypt" && path[2] == "dns" && path[3] == "credentials" && key != "DNSUPDATE_TSIG_FILE" {
			*result = append(*result, path)
		}
		if len(path) == 4 && path[0] == "contact" && path[2] == "webhooks" && raw != nil && strings.TrimSpace(fmt.Sprint(raw)) != "" {
			*result = append(*result, path)
		}
		if len(path) == 2 && path[0] == "db" && path[1] == "url" && isCredentialURL(raw) || len(path) == 3 && path[0] == "db" && path[1] == "cache" && path[2] == "url" && isCredentialURL(raw) {
			*result = append(*result, path)
		}
		if len(path) == 4 && path[0] == "db" && path[1] == "cluster" && path[3] == "url" && isCredentialURL(raw) {
			*result = append(*result, path)
		}
		if len(path) == 3 && path[0] == "webhooks" && key == "secret" {
			*result = append(*result, path)
		}
		if child, ok := raw.(map[string]any); ok {
			collectDynamicSecretMapPaths(child, path, result)
		}
	}
}

func normalizeLibSQLURLToken(root *yaml.Node, secretRoot map[string]any) (urlChanged bool, secretChanged bool, err error) {
	urlNode := yamlPathNode(root, []string{"db", "url"})
	if urlNode == nil || urlNode.Kind != yaml.ScalarNode {
		return false, false, nil
	}
	driverNode := yamlPathNode(root, []string{"db", "driver"})
	driver := ""
	if driverNode != nil {
		driver = strings.ToLower(strings.TrimSpace(driverNode.Value))
	}
	parsed, err := url.Parse(urlNode.Value)
	if err != nil {
		return false, false, nil
	}
	if driver != "libsql" && driver != "turso" && !strings.EqualFold(parsed.Scheme, "libsql") && !strings.EqualFold(parsed.Scheme, "https") && !strings.EqualFold(parsed.Scheme, "http") {
		return false, false, nil
	}
	query := parsed.Query()
	var token string
	queryChanged := false
	for _, key := range []string{"authToken", "auth_token", "jwt"} {
		values := query[key]
		if len(values) > 0 {
			queryChanged = true
		}
		for _, value := range values {
			if token == "" && value != "" {
				token = value
			}
		}
		query.Del(key)
	}
	secretChanged = false
	if token != "" {
		current, _ := nestedValue(secretRoot, []string{"db", "token"}).(string)
		if strings.TrimSpace(current) == "" {
			if sourceToken := yamlPathNode(root, []string{"db", "token"}); sourceToken != nil {
				current = strings.TrimSpace(sourceToken.Value)
			}
		}
		if strings.TrimSpace(current) == "" {
			setNested(secretRoot, []string{"db", "token"}, token)
			secretChanged = true
		} else {
			if nestedValue(secretRoot, []string{"db", "token"}) == nil {
				setNested(secretRoot, []string{"db", "token"}, current)
				secretChanged = true
			}
			fmt.Fprintln(os.Stderr, "config: warning: db.url token dropped because db.token is already set")
		}
	}
	if queryChanged {
		parsed.RawQuery = query.Encode()
		urlNode.Value = parsed.String()
	}
	return queryChanged, secretChanged, nil
}

func isCredentialURL(raw any) bool {
	value, ok := raw.(string)
	if !ok || value == "" {
		return false
	}
	return operatorURL(&yaml.Node{Kind: yaml.ScalarNode, Value: value})
}
