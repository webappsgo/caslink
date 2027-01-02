package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/gofrs/flock"
	serverconfig "github.com/webappsgo/caslink/src/config"
	"gopkg.in/yaml.v3"
)

func BeginWork(configName string) (func(), error) {
	configDir, err := GetConfigDir()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(configDir, 0700); err != nil {
		return nil, fmt.Errorf("create client config directory: %w", err)
	}
	if err := securePrivateDir(configDir); err != nil {
		return nil, fmt.Errorf("secure client config directory: %w", err)
	}
	lockPath := filepath.Join(configDir, "cli.lock")
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("open client instance lock: %w", err)
	}
	if err := lockFile.Close(); err != nil {
		return nil, fmt.Errorf("close client instance lock: %w", err)
	}
	if err := securePrivateFile(lockPath); err != nil {
		return nil, fmt.Errorf("secure client instance lock: %w", err)
	}
	lock := flock.New(lockPath)
	if err := lock.Lock(); err != nil {
		return nil, fmt.Errorf("acquire client instance lock: %w", err)
	}
	unlock := func() {
		_ = lock.Unlock()
		_ = lock.Close()
	}
	if err := resetStaleClient(configDir, configName); err != nil {
		unlock()
		return nil, err
	}
	return unlock, nil
}

func resetStaleClient(configDir, configName string) error {
	if !serverconfig.AppResetEnabled() {
		return nil
	}
	configPath, err := configFilePath(configName)
	if err != nil {
		return err
	}
	configTarget, configInfo, err := resolveClientConfigFile(configPath)
	if err != nil {
		return fmt.Errorf("inspect client configuration before reset: %w", err)
	}
	configExists := configInfo != nil
	version := ""
	if configExists {
		version, err = readClientSpecVersion(configTarget)
		if err != nil {
			return fmt.Errorf("read client spec version before reset: %w", err)
		}
	}
	cacheDir, err := GetCacheDir()
	if err != nil {
		return err
	}
	logDir, err := GetLogDir()
	if err != nil {
		return err
	}
	priorClientState, err := clientRuntimeStateExists(cacheDir, logDir)
	if err != nil {
		return fmt.Errorf("inspect client state before reset: %w", err)
	}
	stale := configExists && version != "" && (!isClientSpecVersion(version) || version < serverconfig.ResetCutoffVersion())
	if configExists && version == "" && priorClientState {
		stale = true
	}
	if !configExists && priorClientState {
		stale = true
	}
	if !stale {
		return nil
	}
	if err := wipeClientConfig(configDir, configPath); err != nil {
		return err
	}
	if err := wipeClientCache(cacheDir); err != nil {
		return err
	}
	if err := wipeClientLogs(logDir); err != nil {
		return err
	}
	config := defaultConfig()
	config.ConfigPath = configPath
	config.AppSpecVersion = serverconfig.RecordedSpecVersion()
	if err := SaveCLIConfig(&config); err != nil {
		return fmt.Errorf("write client configuration after reset: %w", err)
	}
	if strings.TrimSpace(version) == "" {
		version = "missing"
	}
	fmt.Fprintf(os.Stderr, "WARN installed client spec version %s was reset to required version %s; client settings and tokens were deleted and the client must be configured again\n", version, serverconfig.RecordedSpecVersion())
	return nil
}

func readClientSpecVersion(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		return "", err
	}
	app, _ := root["app"].(map[string]any)
	value, _ := app["spec_version"]
	if value == nil {
		return "", nil
	}
	return strings.TrimSpace(fmt.Sprint(value)), nil
}

func resolveClientConfigFile(path string) (string, os.FileInfo, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return "", nil, err
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return path, nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	if info.Mode()&os.ModeSymlink == 0 {
		if !info.Mode().IsRegular() {
			return "", nil, fmt.Errorf("config path %s is not a regular file", path)
		}
		return path, info, nil
	}
	target, err := filepath.EvalSymlinks(path)
	if errors.Is(err, os.ErrNotExist) {
		linkTarget, readErr := os.Readlink(path)
		if readErr != nil {
			return "", nil, readErr
		}
		if !filepath.IsAbs(linkTarget) {
			linkTarget = filepath.Join(filepath.Dir(path), linkTarget)
		}
		target = filepath.Clean(linkTarget)
		_, err = os.Stat(target)
		if errors.Is(err, os.ErrNotExist) {
			return target, nil, nil
		}
	}
	if err != nil {
		return "", nil, err
	}
	info, err = os.Stat(target)
	if err != nil {
		return "", nil, err
	}
	if !info.Mode().IsRegular() {
		return "", nil, fmt.Errorf("config path target %s is not a regular file", target)
	}
	return target, info, nil
}

func isClientSpecVersion(version string) bool {
	if len(version) != 12 {
		return false
	}
	for _, digit := range version {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}

func clientRuntimeStateExists(cacheDir, logDir string) (bool, error) {
	cachePath := filepath.Join(cacheDir, "http")
	cacheInfo, err := os.Lstat(cachePath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if err == nil {
		if cacheInfo.Mode()&os.ModeSymlink != 0 || cacheInfo.Mode().IsRegular() {
			return true, nil
		}
		if cacheInfo.IsDir() {
			entries, readErr := os.ReadDir(cachePath)
			if readErr != nil {
				return false, readErr
			}
			if len(entries) > 0 {
				return true, nil
			}
		}
	}
	entries, err := os.ReadDir(logDir)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		if entry.Name() == "cli.log" || strings.HasPrefix(entry.Name(), "cli.log.") {
			return true, nil
		}
	}
	return false, nil
}

func wipeClientConfig(configDir, configPath string) error {
	directoryInfo, statErr := os.Lstat(configDir)
	linkedDirectory := statErr == nil && directoryInfo.Mode()&os.ModeSymlink != 0
	entries, err := os.ReadDir(configDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read client config directory for reset: %w", err)
	}
	var linkedUnknown []string
	for _, entry := range entries {
		name := entry.Name()
		entryPath := filepath.Join(configDir, name)
		if filepath.Clean(entryPath) == filepath.Clean(configPath) {
			continue
		}
		if name == "cli.lock" || name == "server.yml" || name == "secrets.yml" || name == "agent.yml" || name == "agent.lock" || name == "instance.lock" || name == "server.d" || name == "security" || name == "ssl" || name == "tor" || name == "i2p" {
			continue
		}
		if name == "token" || filepath.Ext(name) == ".yml" || filepath.Ext(name) == ".yaml" {
			if err := os.RemoveAll(entryPath); err != nil {
				return fmt.Errorf("remove client config entry %s: %w", name, err)
			}
			continue
		}
		if linkedDirectory {
			linkedUnknown = append(linkedUnknown, entryPath)
		}
	}
	warnLinkedClientEntries("configuration", linkedUnknown)
	return nil
}

func wipeClientCache(cacheDir string) error {
	return wipeClientRuntimePath(filepath.Join(cacheDir, "http"), isClientCacheEntry)
}

func isClientCacheEntry(name string) bool {
	if len(name) != 64 {
		return false
	}
	for _, digit := range name {
		if (digit < '0' || digit > '9') && (digit < 'a' || digit > 'f') {
			return false
		}
	}
	return true
}

func wipeClientLogs(logDir string) error {
	directoryInfo, statErr := os.Lstat(logDir)
	linkedDirectory := statErr == nil && directoryInfo.Mode()&os.ModeSymlink != 0
	entries, err := os.ReadDir(logDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read client log directory for reset: %w", err)
	}
	var linkedUnknown []string
	for _, entry := range entries {
		name := entry.Name()
		if name == "cli.log" || strings.HasPrefix(name, "cli.log.") {
			if err := os.Remove(filepath.Join(logDir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("remove client log entry %s: %w", name, err)
			}
			continue
		}
		if linkedDirectory && name != "audit.log" && name != "audit.log.anchor" && name != "audit" && name != "server.log" && name != "security.log" && name != "tor.log" && name != "i2pd.log" && name != "agent.log" && name != "old" {
			linkedUnknown = append(linkedUnknown, filepath.Join(logDir, name))
		}
	}
	warnLinkedClientEntries("log", linkedUnknown)
	return nil
}

func warnLinkedClientEntries(label string, entries []string) {
	if len(entries) > 0 {
		fmt.Fprintf(os.Stderr, "WARN client reset left unspecified entries in linked %s directory untouched: %s\n", label, strings.Join(entries, ", "))
	}
}

func wipeClientRuntimePath(path string, linkedMatch func(string) bool) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	linked := info.Mode()&os.ModeSymlink != 0
	if linked {
		resolved, err := filepath.EvalSymlinks(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("resolve client reset path %s: %w", path, err)
		}
		path = resolved
		info, err = os.Stat(path)
		if err != nil {
			return err
		}
	}
	if !info.IsDir() {
		return fmt.Errorf("client reset path is not a directory: %s", path)
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	var linkedUnknown []string
	for _, entry := range entries {
		if linked && !linkedMatch(entry.Name()) {
			linkedUnknown = append(linkedUnknown, filepath.Join(path, entry.Name()))
			continue
		}
		if err := os.RemoveAll(filepath.Join(path, entry.Name())); err != nil {
			return err
		}
	}
	warnLinkedClientEntries("cache", linkedUnknown)
	return nil
}
