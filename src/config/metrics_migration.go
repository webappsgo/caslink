package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

func migrateLegacyMetricsConfig(files []string, configDir string) error {
	canonicalDestinations := make(map[string]bool)
	canonicalSecrets := make(map[string]string)
	legacySecrets := make(map[string]string)
	for _, path := range files {
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read metrics configuration %s: %w", path, err)
		}
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse metrics configuration %s: %w", path, err)
		}
		if len(document.Content) == 0 {
			continue
		}
		root := document.Content[0]
		if parsed, _, parseErr := parseConfigFile(data); parseErr == nil {
			metrics, _ := parsed["metrics"].(map[string]any)
			var paths []string
			configLeafPaths(metrics, "metrics", &paths)
			for _, key := range paths {
				canonicalDestinations[key] = true
			}
		}
		collectMetricsSecretValues(root, []string{"metrics"}, canonicalSecrets)
		collectMetricsSecretValues(root, []string{"server", "metrics"}, legacySecrets)
		collectLegacyMetricsAuthTokens(root, []string{"metrics"}, legacySecrets)
		collectLegacyMetricsAuthTokens(root, []string{"server", "metrics"}, legacySecrets)
		collectLegacySingleLokiToken(root, []string{"metrics"}, legacySecrets)
		collectLegacySingleLokiToken(root, []string{"server", "metrics"}, legacySecrets)
	}
	for key, value := range legacySecrets {
		if _, canonical := canonicalSecrets[key]; !canonical {
			canonicalSecrets[key] = value
		}
	}
	for key, value := range canonicalSecrets {
		if strings.TrimSpace(value) == "" {
			continue
		}
		if _, exists, err := GetSecretValue(configDir, key); err != nil {
			return fmt.Errorf("read canonical metrics secret %s: %w", key, err)
		} else if exists {
			continue
		}
		if legacy, exists, err := getLegacyMetricsSecret(configDir, key); err != nil {
			return fmt.Errorf("read legacy metrics secret for %s: %w", key, err)
		} else if exists {
			value = legacy
		}
		if err := SetSecretValue(configDir, key, value); err != nil {
			return fmt.Errorf("migrate metrics secret %s: %w", key, err)
		}
	}

	for _, path := range files {
		if filepath.Base(path) != "server.yml" && filepath.Base(filepath.Dir(path)) != "server.d" {
			continue
		}
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read metrics configuration %s: %w", path, err)
		}
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil {
			continue
		}
		if len(document.Content) == 0 {
			continue
		}
		root := document.Content[0]
		changed := false
		legacy := findYAMLConfigPath(root, []string{"server", "metrics"})
		if legacy != nil {
			if legacy.Kind != yaml.MappingNode {
				fmt.Fprintf(os.Stderr, "config: warning: %s line %d key server.metrics is malformed; retaining it in the source file\n", path, legacy.Line)
			} else {
				if err := migrateLegacyMetricsNode(root, legacy, nil, canonicalDestinations); err != nil {
					return fmt.Errorf("migrate server.metrics in %s: %w", path, err)
				}
				removeYAMLConfigPath(root, []string{"server", "metrics"})
				changed = true
			}
		}
		for _, keys := range [][]string{
			{"metrics", "auth", "tokens"},
			{"metrics", "prometheus", "token"},
			{"metrics", "grafana", "token"},
			{"metrics", "loki", "token", "pull"},
			{"metrics", "loki", "token", "push"},
			{"metrics", "loki", "username"},
			{"metrics", "loki", "password"},
		} {
			if findYAMLConfigPath(root, keys) != nil {
				removeYAMLConfigPath(root, keys)
				changed = true
			}
		}
		if oldToken := findYAMLConfigPath(root, []string{"metrics", "loki", "token"}); oldToken != nil && oldToken.Kind == yaml.ScalarNode {
			removeYAMLConfigPath(root, []string{"metrics", "loki", "token"})
			changed = true
		}
		if !changed {
			continue
		}
		if err := writeLegacyConfigWithBackup(path, data, &document); err != nil {
			return err
		}
	}
	return nil
}

func getLegacyMetricsSecret(configDir, key string) (string, bool, error) {
	legacyKeys := map[string][]string{
		"metrics.prometheus.token": {"server.metrics.auth.tokens.prometheus", "metrics.auth.tokens.prometheus"},
		"metrics.grafana.token":    {"server.metrics.auth.tokens.grafana", "metrics.auth.tokens.grafana"},
		"metrics.loki.token.pull":  {"server.metrics.auth.tokens.loki", "metrics.auth.tokens.loki"},
		"metrics.loki.token.push":  {"server.metrics.loki.token", "metrics.loki.token"},
	}
	for _, legacyKey := range legacyKeys[key] {
		value, exists, err := GetSecretValue(configDir, legacyKey)
		if err != nil {
			return "", false, err
		}
		if exists {
			return value, true, nil
		}
	}
	return "", false, nil
}

func collectMetricsSecretValues(root *yaml.Node, prefix []string, values map[string]string) {
	for _, service := range []string{"prometheus", "grafana"} {
		if value := findYAMLConfigPath(root, append(append([]string(nil), prefix...), service, "token")); value != nil && value.Kind == yaml.ScalarNode {
			values["metrics."+service+".token"] = value.Value
		}
	}
	for _, name := range []string{"pull", "push"} {
		if value := findYAMLConfigPath(root, append(append([]string(nil), prefix...), "loki", "token", name)); value != nil && value.Kind == yaml.ScalarNode {
			values["metrics.loki.token."+name] = value.Value
		}
	}
	for _, name := range []string{"username", "password"} {
		if value := findYAMLConfigPath(root, append(append([]string(nil), prefix...), "loki", name)); value != nil && value.Kind == yaml.ScalarNode {
			values["metrics.loki."+name] = value.Value
		}
	}
}

func collectLegacySingleLokiToken(root *yaml.Node, prefix []string, values map[string]string) {
	value := findYAMLConfigPath(root, append(append([]string(nil), prefix...), "loki", "token"))
	if value != nil && value.Kind == yaml.ScalarNode {
		values["metrics.loki.token.push"] = value.Value
	}
}

func collectLegacyMetricsAuthTokens(root *yaml.Node, prefix []string, values map[string]string) {
	tokens := findYAMLConfigPath(root, append(append([]string(nil), prefix...), "auth", "tokens"))
	if tokens == nil || tokens.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(tokens.Content); index += 2 {
		service, value := tokens.Content[index].Value, tokens.Content[index+1]
		if value.Kind != yaml.ScalarNode {
			continue
		}
		key := ""
		switch service {
		case "prometheus":
			key = "metrics.prometheus.token"
		case "grafana":
			key = "metrics.grafana.token"
		case "loki":
			key = "metrics.loki.token.pull"
		}
		if key != "" {
			values[key] = value.Value
		}
	}
}

func migrateLegacyMetricsNode(root, node *yaml.Node, suffix []string, canonicalDestinations map[string]bool) error {
	if node.Kind == yaml.MappingNode {
		for index := 0; index+1 < len(node.Content); index += 2 {
			next := append(append([]string(nil), suffix...), node.Content[index].Value)
			if err := migrateLegacyMetricsNode(root, node.Content[index+1], next, canonicalDestinations); err != nil {
				return err
			}
		}
		return nil
	}
	if len(suffix) == 0 || strings.HasPrefix(strings.Join(suffix, "."), "auth.tokens.") || isMetricsSecretPath(suffix) {
		return nil
	}
	path := "metrics." + strings.Join(suffix, ".")
	if canonicalDestinations[path] {
		return nil
	}
	return setYAMLNodePath(root, append([]string{"metrics"}, suffix...), cloneYAMLNode(node))
}

func isMetricsSecretPath(suffix []string) bool {
	path := strings.Join(suffix, ".")
	return path == "prometheus.token" || path == "grafana.token" || path == "loki.token.pull" || path == "loki.token.push" || path == "loki.username" || path == "loki.password" || path == "loki.token"
}
