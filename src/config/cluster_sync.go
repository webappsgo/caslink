package config

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// BuildClusterSharedFiles converts the database's flat JSON configuration rows
// and mirrored assets into safe relative files for atomic cluster import.
func BuildClusterSharedFiles(records map[string]string) (map[string][]byte, error) {
	clusterConfig := make(map[string]any)
	files := make(map[string][]byte)
	for key, encoded := range records {
		if strings.HasPrefix(key, "assets.") {
			name := strings.TrimPrefix(key, "assets.")
			clean := filepath.Clean(name)
			if name == "" || filepath.IsAbs(name) || clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || strings.ContainsAny(name, "\\\x00") {
				return nil, fmt.Errorf("invalid mirrored asset name")
			}
			if strings.TrimSpace(encoded) == "null" {
				continue
			}
			var content string
			if err := json.Unmarshal([]byte(encoded), &content); err != nil {
				return nil, fmt.Errorf("decode mirrored asset %q: %w", name, err)
			}
			data, err := base64.StdEncoding.DecodeString(content)
			if err != nil {
				return nil, fmt.Errorf("decode mirrored asset %q content: %w", name, err)
			}
			files[filepath.ToSlash(filepath.Join("assets", name))] = data
			continue
		}
		key = canonicalClusterConfigKey(key)
		if isNodeLocalClusterConfigKey(key) {
			return nil, fmt.Errorf("node-local configuration key %q is stored in cluster config", key)
		}
		parts := strings.Split(key, ".")
		for _, part := range parts {
			if strings.TrimSpace(part) == "" || strings.ContainsAny(part, "/\\\x00") {
				return nil, fmt.Errorf("invalid cluster configuration key")
			}
		}
		var value any
		if err := json.Unmarshal([]byte(encoded), &value); err != nil {
			value = encoded
		}
		if value == nil {
			return nil, fmt.Errorf("cluster configuration key %q contains null", key)
		}
		if err := setNestedAreaValue(clusterConfig, parts, value); err != nil {
			return nil, fmt.Errorf("set cluster configuration key %q: %w", key, err)
		}
	}
	if len(clusterConfig) > 0 {
		data, err := yaml.Marshal(clusterConfig)
		if err != nil {
			return nil, fmt.Errorf("encode cluster configuration: %w", err)
		}
		files[filepath.ToSlash(filepath.Join("server.d", "cluster.yml"))] = append([]byte("# Generated from the cluster database. Do not edit: change shared settings in the admin panel, the CLI or the API.\n"), data...)
	}
	return files, nil
}

// WriteClusterSharedConfig regenerates this node's local cluster settings cache
// from the database snapshot.
func WriteClusterSharedConfig(configDir string, records map[string]string) error {
	files, err := BuildClusterSharedFiles(records)
	if err != nil {
		return err
	}
	relativePath := filepath.ToSlash(filepath.Join("server.d", "cluster.yml"))
	data, exists := files[relativePath]
	if !exists {
		data = []byte("# Generated from the cluster database. Do not edit: change shared settings in the admin panel, the CLI or the API.\n{}\n")
	}
	directory := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create cluster configuration directory: %w", err)
	}
	info, err := os.Stat(directory)
	if err != nil {
		return fmt.Errorf("inspect cluster configuration directory: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("cluster configuration path is not a directory")
	}
	if err := atomicWriteConfigFile(filepath.Join(directory, "cluster.yml"), data); err != nil {
		return fmt.Errorf("write cluster configuration cache: %w", err)
	}
	return nil
}

func canonicalClusterConfigKey(key string) string {
	for _, alias := range []struct{ from, to string }{
		{"branding.", "server.branding."},
		{"server.rate_limit.", "limit."},
		{"server.limits.", "limit."},
		{"rate_limit.", "limit."},
		{"limits.", "limit."},
		{"cors.", "web.cors."},
	} {
		if strings.HasPrefix(key, alias.from) {
			return alias.to + strings.TrimPrefix(key, alias.from)
		}
	}
	return key
}

func isNodeLocalClusterConfigKey(key string) bool {
	if key == "server.cluster.prune_after" {
		return false
	}
	if key == "server.cluster" || strings.HasPrefix(key, "server.cluster.") {
		return true
	}
	for _, prefix := range []string{
		"db", "server.cache", "ssl", "server.ssl",
		"proxy", "server.port", "server.address", "server.fqdn",
		"server.mode", "server.api_version", "server.baseurl", "server.pidfile",
		"server.daemonize", "server.debug",
	} {
		if key == prefix || strings.HasPrefix(key, prefix+".") {
			return true
		}
	}
	return false
}
