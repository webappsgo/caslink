package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/webappsgo/caslink/src/paths"
)

// PrepareResetConfigRead applies the sole permitted preflight write: correcting
// private configuration permissions after the PID guard and before file reads.
func PrepareResetConfigRead(configDir string) error {
	resolvedDir, err := paths.ResolveDirectory(configDir)
	if err != nil {
		return fmt.Errorf("resolve configuration directory: %w", err)
	}
	return ensurePrivateConfigSources(resolvedDir)
}

// LoadResetConfigFromDir reads the current config layers without changing them.
func LoadResetConfigFromDir(configDir string) (*ServerConfig, bool, error) {
	resolvedDir, err := paths.ResolveDirectory(configDir)
	if err != nil {
		return nil, false, fmt.Errorf("resolve configuration directory: %w", err)
	}
	defaults, err := defaultConfigMap()
	if err != nil {
		return nil, false, fmt.Errorf("load configuration defaults: %w", err)
	}
	merged := defaults
	files := []string{filepath.Join(resolvedDir, "server.yml")}
	files = append(files, startupDropInFiles(resolvedDir)...)
	secretsPath := filepath.Join(resolvedDir, "secrets.yml")
	files = append(files, secretsPath)
	configFilesExist := false
	connectionSettingsSaved := false
	for _, file := range files {
		data, readErr := readRegularConfigFile(file)
		if errors.Is(readErr, os.ErrNotExist) {
			continue
		}
		if readErr != nil {
			return nil, false, fmt.Errorf("read reset configuration source %s: %w", file, readErr)
		}
		configFilesExist = true
		layer, invalid, parseErr := parseConfigFile(data)
		if parseErr != nil {
			return nil, false, fmt.Errorf("parse reset configuration source %s: %w", file, parseErr)
		}
		for _, path := range []string{"db", "cache"} {
			if _, exists := configPathValue(layer, path); exists {
				connectionSettingsSaved = true
			}
		}
		mergeInvalidDefaults(merged, defaults, invalid, file)
		candidate, ok := mergeConfigValue(merged, layer, "").(map[string]any)
		if !ok {
			return nil, false, fmt.Errorf("merge reset configuration source %s", file)
		}
		merged = candidate
	}
	expandResetEnvironment(merged)
	encoded, err := yaml.Marshal(merged)
	if err != nil {
		return nil, false, fmt.Errorf("encode reset configuration view: %w", err)
	}
	cfg := *DefaultConfig()
	if err := yaml.Unmarshal(encoded, &cfg); err != nil {
		return nil, false, fmt.Errorf("decode reset configuration view: %w", err)
	}
	if !connectionSettingsSaved {
		applyResetConnectionEnvironment(&cfg)
	}
	if err := decryptConnectionSecrets(&cfg); err != nil {
		return nil, false, fmt.Errorf("decrypt reset database connection settings: %w", err)
	}
	return &cfg, configFilesExist, nil
}

func expandResetEnvironment(value any) {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if text, ok := child.(string); ok {
				typed[key] = os.ExpandEnv(text)
				continue
			}
			expandResetEnvironment(child)
		}
	case []any:
		for index, child := range typed {
			if text, ok := child.(string); ok {
				typed[index] = os.ExpandEnv(text)
				continue
			}
			expandResetEnvironment(child)
		}
	}
}

func applyResetConnectionEnvironment(cfg *ServerConfig) {
	if value := strings.TrimSpace(os.Getenv("DATABASE_URL")); value != "" {
		cfg.Server.Database.URL = value
		return
	}
	db := &cfg.Server.Database
	if value := strings.TrimSpace(os.Getenv("DB_TYPE")); value != "" {
		db.Driver = normalizeDatabaseDriver(value)
	}
	if value := strings.TrimSpace(os.Getenv("DB_HOST")); value != "" {
		if db.Driver == "sqlite" || filepath.IsAbs(value) || strings.HasPrefix(strings.ToLower(value), "file:") {
			db.URL = value
		} else {
			db.Host = value
		}
	}
	if value := strings.TrimSpace(os.Getenv("DB_NAME")); value != "" {
		db.Name = value
	}
	if value := strings.TrimSpace(os.Getenv("DB_USER")); value != "" {
		db.Username = value
	}
	if value := strings.TrimSpace(os.Getenv("DB_PASSWORD")); value != "" {
		db.Password = value
	}
	if value := strings.TrimSpace(os.Getenv("DB_TOKEN")); value != "" {
		db.Token = value
	}
	if value := strings.TrimSpace(os.Getenv("DB_PORT")); value != "" {
		if port, err := strconv.Atoi(value); err == nil && port > 0 && port <= 65535 {
			db.Port = port
		}
	}
	cache := &cfg.Cache
	if value := strings.TrimSpace(os.Getenv("CACHE_URL")); value != "" {
		cache.URL = value
		return
	}
	if value := strings.TrimSpace(os.Getenv("CACHE_TYPE")); value != "" {
		cache.Type = strings.ToLower(value)
	}
	if value := strings.TrimSpace(os.Getenv("CACHE_HOST")); value != "" {
		cache.Host = value
	}
	if value := strings.TrimSpace(os.Getenv("CACHE_USER")); value != "" {
		cache.Username = value
	}
	if value := strings.TrimSpace(os.Getenv("CACHE_PASSWORD")); value != "" {
		cache.Password = value
	}
	if value := strings.TrimSpace(os.Getenv("CACHE_PORT")); value != "" {
		if port, err := strconv.Atoi(value); err == nil && port > 0 && port <= 65535 {
			cache.Port = port
		}
	}
	if value := strings.TrimSpace(os.Getenv("CACHE_DB")); value != "" {
		if database, err := strconv.Atoi(value); err == nil && database >= 0 {
			cache.DB = database
		}
	}
}
