package mode

import (
	"os"
	"strconv"
	"strings"
)

// Mode represents the application mode
type Mode string

const (
	// Production mode - optimized for production use
	Production Mode = "production"

	// Development mode - enables debug features, verbose logging
	Development Mode = "development"

	// Debug mode - development behavior with independently controlled debug endpoints
	Debug Mode = "debug"
)

// String returns the string representation of the mode
func (m Mode) String() string {
	return string(m)
}

// IsProduction returns true if running in production mode
func (m Mode) IsProduction() bool {
	return m == Production
}

// IsDevelopment returns true if running in development mode
func (m Mode) IsDevelopment() bool {
	return m == Development || m == Debug
}

// Detect determines the application mode from various sources.
//
// Priority order:
// 1. CLI flag (--mode)
// 2. Environment variable (MODE)
// 3. Config file (server.mode)
// 4. Default: production
//
// Production mode is the default for safety.
func Detect(cliMode string, configMode string) Mode {
	// Priority 1: CLI flag
	if cliMode != "" {
		return parseMode(cliMode)
	}

	// Priority 2: the single mode environment variable defined by PART 5.
	if value := os.Getenv("MODE"); value != "" {
		return parseMode(value)
	}

	// Priority 3: Config file
	if configMode != "" {
		return parseMode(configMode)
	}

	// Default: production (safe default)
	return Production
}

// parseMode parses a mode string into a Mode type
func parseMode(s string) Mode {
	normalized := strings.ToLower(strings.TrimSpace(s))

	switch normalized {
	case "development", "dev", "devel":
		return Development
	case "debug":
		return Debug
	case "production", "prod", "release":
		return Production
	default:
		// Unknown mode defaults to production for safety
		return Production
	}
}

// IsContainer detects if running inside a container
func IsContainer() bool {
	return detectContainer(os.Getenv, func(path string) bool {
		_, err := os.Stat(path)
		return err == nil
	}, os.ReadFile, parentProcessName)
}

func detectContainer(getenv func(string) string, fileExists func(string) bool, readFile func(string) ([]byte, error), parentName func() string) bool {
	if getenv("INVOCATION_ID") != "" || getenv("RC_SVCNAME") != "" {
		return false
	}
	for _, path := range []string{"/.dockerenv", "/.containerenv", "/run/.containerenv", "/dev/lxc"} {
		if fileExists(path) {
			return true
		}
	}
	for _, name := range []string{"container", "CONTAINER", "DOCKER_CONTAINER", "KUBERNETES_SERVICE_HOST"} {
		if getenv(name) != "" {
			return true
		}
	}
	if isContainerProcess(parentName()) {
		return true
	}
	data, err := readFile("/proc/1/cgroup")
	if err == nil {
		cgroup := strings.ToLower(string(data))
		for _, marker := range []string{"docker", "kubepods", "lxc"} {
			if strings.Contains(cgroup, marker) {
				return true
			}
		}
	}
	return false
}

func isContainerProcess(name string) bool {
	switch strings.TrimSpace(strings.ToLower(name)) {
	case "tini", "dumb-init", "s6-svscan", "runsv", "runsvdir", "catatonit", "docker-init", "caslink":
		return true
	default:
		return false
	}
}

func parentProcessName() string {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(os.Getppid()) + "/comm")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}
