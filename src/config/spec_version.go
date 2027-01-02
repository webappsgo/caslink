package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/webappsgo/caslink/src/paths"
)

const currentSpecVersion = "202701010244"
const resetCutoffVersion = "202612311211"

// CurrentSpecVersion returns the timestamp from this build's AI.md title.
func CurrentSpecVersion() string { return currentSpecVersion }

// ResetCutoffVersion returns the active reset cutoff or the persistent floor.
func ResetCutoffVersion() string {
	if AppReset {
		return laterVersion(laterVersion(resetCutoffVersion, activeAppResetCutoff()), AppResetFloor)
	}
	return AppResetFloor
}

// AppResetEnabled reports whether this build may reset an installation.
func AppResetEnabled() bool { return AppReset || AppResetFloor != "" }

// RecordedSpecVersion returns the later of the title and enabled override.
func RecordedSpecVersion() string {
	return laterVersion(laterVersion(currentSpecVersion, activeAppResetCutoff()), AppResetFloor)
}

func activeAppResetCutoff() string {
	return activeAppResetCutoffAt(AppReset, AppResetCutoff, time.Now())
}

func activeAppResetCutoffAt(enabled bool, cutoff string, now time.Time) string {
	if enabled && cutoff <= now.UTC().Format("200601021504") {
		return cutoff
	}
	return ""
}

func laterVersion(left, right string) string {
	if right > left {
		return right
	}
	return left
}

// InspectConfigSpecVersion reports the spec version recorded by the
// base configuration and whether existing configuration requires a reset.
func InspectConfigSpecVersion(configDir string) (recorded string, configFilesExist bool, resetRequired bool, err error) {
	resolvedConfigDir, err := paths.ResolveDirectory(configDir)
	if err != nil {
		return "", false, false, fmt.Errorf("resolve configuration directory: %w", err)
	}
	configPath := filepath.Join(resolvedConfigDir, "server.yml")
	if _, statErr := os.Lstat(configPath); statErr == nil {
		configFilesExist = true
		if data, readErr := os.ReadFile(configPath); readErr == nil {
			var root map[string]any
			if yamlErr := yaml.Unmarshal(data, &root); yamlErr == nil {
				if server, ok := root["server"].(map[string]any); ok {
					if value, ok := server["spec_version"]; ok {
						switch value.(type) {
						case string, int, int64, uint64:
							recorded = strings.TrimSpace(fmt.Sprint(value))
						}
					}
				}
			}
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return "", false, false, fmt.Errorf("inspect base configuration: %w", statErr)
	}
	for _, name := range []string{"secrets.yml"} {
		if _, statErr := os.Lstat(filepath.Join(resolvedConfigDir, name)); statErr == nil {
			configFilesExist = true
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return recorded, configFilesExist, false, fmt.Errorf("inspect configuration path %s: %w", name, statErr)
		}
	}
	dropInDir := filepath.Join(resolvedConfigDir, "server.d")
	entries, readErr := os.ReadDir(dropInDir)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return recorded, configFilesExist, false, fmt.Errorf("read drop-in directory: %w", readErr)
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) {
			continue
		}
		configFilesExist = true
		break
	}
	validVersion := len(recorded) == 12
	for _, digit := range recorded {
		validVersion = validVersion && digit >= '0' && digit <= '9'
	}
	cutoff := ResetCutoffVersion()
	resetRequired = AppResetEnabled() && configFilesExist && (!validVersion || recorded < cutoff)
	return recorded, configFilesExist, resetRequired, nil
}
