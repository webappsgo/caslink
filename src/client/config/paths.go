package config

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func GetDataDir() (string, error) {
	if runtime.GOOS == "windows" {
		base := os.Getenv("LOCALAPPDATA")
		if base == "" {
			return "", fmt.Errorf("LOCALAPPDATA environment variable not set")
		}
		return filepath.Join(base, "webappsgo", "caslink", "data"), nil
	}
	base := os.Getenv("XDG_DATA_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("cannot determine home directory: %w", err)
		}
		base = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(base, "webappsgo", "caslink"), nil
}

func GetCacheDir() (string, error) {
	if runtime.GOOS == "windows" {
		base := os.Getenv("LOCALAPPDATA")
		if base == "" {
			return "", fmt.Errorf("LOCALAPPDATA environment variable not set")
		}
		return filepath.Join(base, "webappsgo", "caslink", "cache"), nil
	}
	base := os.Getenv("XDG_CACHE_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("cannot determine home directory: %w", err)
		}
		base = filepath.Join(home, ".cache")
	}
	return filepath.Join(base, "webappsgo", "caslink"), nil
}

func GetLogDir() (string, error) {
	if runtime.GOOS == "windows" {
		base := os.Getenv("LOCALAPPDATA")
		if base == "" {
			return "", fmt.Errorf("LOCALAPPDATA environment variable not set")
		}
		return filepath.Join(base, "webappsgo", "caslink", "log"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot determine home directory: %w", err)
	}
	return filepath.Join(home, ".local", "log", "webappsgo", "caslink"), nil
}

func GetLogFile() (string, error) {
	dir, err := GetLogDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "cli.log"), nil
}

func GetConfiguredLogFile(cfg *CLIConfig) (string, error) {
	if cfg == nil || strings.TrimSpace(cfg.LogFile) == "" {
		return GetLogFile()
	}
	path := strings.TrimSpace(cfg.LogFile)
	if strings.HasPrefix(path, "~/") || strings.HasPrefix(path, "~\\") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("cannot determine home directory: %w", err)
		}
		path = filepath.Join(home, path[2:])
	}
	if !filepath.IsAbs(path) {
		dir, err := GetLogDir()
		if err != nil {
			return "", err
		}
		path = filepath.Join(dir, path)
	}
	return filepath.Clean(path), nil
}

// ResolveConfigPath maps a named profile or explicit path to its YAML file.
func ResolveConfigPath(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", fmt.Errorf("config profile cannot be empty")
	}
	if strings.ContainsRune(name, 0) {
		return "", fmt.Errorf("config path contains a NUL byte")
	}
	if strings.HasPrefix(name, "~/") || strings.HasPrefix(name, "~\\") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("cannot determine home directory: %w", err)
		}
		name = filepath.Join(home, name[2:])
	}
	if !filepath.IsAbs(name) {
		configDir, err := GetConfigDir()
		if err != nil {
			return "", err
		}
		name = filepath.Join(configDir, name)
	}
	name = filepath.Clean(name)
	ext := filepath.Ext(name)
	if ext == ".yml" || ext == ".yaml" || ext != "" {
		return name, nil
	}
	if _, err := os.Stat(name + ".yml"); err == nil {
		return name + ".yml", nil
	}
	if _, err := os.Stat(name + ".yaml"); err == nil {
		return name + ".yaml", nil
	}
	return name + ".yml", nil
}

// EnsureDirs creates and secures the CLI's user-scoped runtime directories.
func EnsureDirs() error {
	configDir, err := GetConfigDir()
	if err != nil {
		return err
	}
	dataDir, err := GetDataDir()
	if err != nil {
		return err
	}
	cacheDir, err := GetCacheDir()
	if err != nil {
		return err
	}
	logDir, err := GetLogDir()
	if err != nil {
		return err
	}
	for _, dir := range []string{configDir, dataDir, cacheDir, logDir} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("create CLI directory %s: %w", dir, err)
		}
		if err := securePrivateDir(dir); err != nil {
			return fmt.Errorf("secure CLI directory %s: %w", dir, err)
		}
	}
	return nil
}

// InitializeLogging creates the user-private CLI audit log after config load.
func InitializeLogging(cfg *CLIConfig) error {
	logFile, err := GetConfiguredLogFile(cfg)
	if err != nil {
		return err
	}
	dir := filepath.Dir(logFile)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create CLI log directory %s: %w", dir, err)
	}
	defaultDir, defaultErr := GetLogDir()
	if defaultErr == nil {
		rel, relErr := filepath.Rel(defaultDir, dir)
		if relErr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel) {
			if err := securePrivateDir(dir); err != nil {
				return fmt.Errorf("secure CLI log directory %s: %w", dir, err)
			}
		}
	}
	f, err := os.OpenFile(logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("initialize CLI log %s: %w", logFile, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close CLI log %s: %w", logFile, err)
	}
	if err := securePrivateFile(logFile); err != nil {
		return fmt.Errorf("secure CLI log %s: %w", logFile, err)
	}
	return nil
}
