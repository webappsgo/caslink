package config

import (
	"fmt"
	"os"
	"path/filepath"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"gopkg.in/yaml.v3"
)

var dnsCredentialConfigPath = []string{"server", "ssl", "letsencrypt", "dns_credentials"}

func migrateDNSCredentialInputs(configDir string, configFiles []string, cfg *ServerConfig) error {
	key, err := appcrypto.DecodeKey(cfg.Server.Security.EncryptionKey)
	if err != nil {
		return fmt.Errorf("decode encryption key for DNS credential migration: %w", err)
	}
	secretsPath := filepath.Join(configDir, "secrets.yml")
	canonical, err := DNSCredentialSecrets(configDir)
	if err != nil {
		return fmt.Errorf("read DNS credentials for migration: %w", err)
	}
	inputs := make([]map[string]string, 0)
	paths := make([]string, 0)
	for _, path := range configFiles {
		if filepath.Clean(path) == filepath.Clean(secretsPath) {
			continue
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return fmt.Errorf("read configuration for DNS credential migration: %w", readErr)
		}
		root := map[string]any{}
		if err := yaml.Unmarshal(data, &root); err != nil {
			continue
		}
		raw := nestedValue(root, dnsCredentialConfigPath)
		entries, ok := raw.(map[string]any)
		if !ok || len(entries) == 0 {
			continue
		}
		values := make(map[string]string, len(entries))
		for name, rawValue := range entries {
			value, ok := rawValue.(string)
			if !validDNSCredentialName(name) || !ok || value == "" {
				return fmt.Errorf("invalid DNS credential input in %s", filepath.Base(path))
			}
			if _, err := DecryptSecretValue(key, value); err != nil {
				return fmt.Errorf("unable to decrypt DNS credential input in %s", filepath.Base(path))
			}
			values[name] = value
		}
		inputs = append(inputs, values)
		paths = append(paths, path)
	}
	if len(inputs) == 0 {
		return nil
	}
	merged := make(map[string]string)
	for _, values := range inputs {
		for name, value := range values {
			if _, exists := canonical[name]; !exists {
				merged[name] = value
			}
		}
	}
	for name, value := range canonical {
		merged[name] = value
	}
	encrypted := make(map[string]string, len(merged))
	for name, value := range merged {
		if len(value) >= len(secretValueEncryptionPrefix) && value[:len(secretValueEncryptionPrefix)] == secretValueEncryptionPrefix {
			encrypted[name] = value
			continue
		}
		encrypted[name], err = EncryptSecretValue(key, value)
		if err != nil {
			return fmt.Errorf("encrypt DNS credential input")
		}
	}
	if err := SetDNSCredentialSecrets(configDir, encrypted); err != nil {
		return fmt.Errorf("persist DNS credential inputs: %w", err)
	}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		root := map[string]any{}
		if err := yaml.Unmarshal(data, &root); err != nil {
			return fmt.Errorf("parse DNS credential input: %w", err)
		}
		removeNestedMap(root, dnsCredentialConfigPath)
		if err := writePrivateYAML(path, root); err != nil {
			return fmt.Errorf("remove migrated DNS credentials from %s: %w", filepath.Base(path), err)
		}
	}
	return nil
}

func removeNestedMap(root map[string]any, path []string) {
	current := root
	for _, part := range path[:len(path)-1] {
		next, ok := current[part].(map[string]any)
		if !ok {
			return
		}
		current = next
	}
	delete(current, path[len(path)-1])
}
