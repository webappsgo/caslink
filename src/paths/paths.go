package paths

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	projectOrg  = "webappsgo"
	projectName = "caslink"
)

// startedElevated records the startup privilege state before any service
// privilege drop can change the effective user.
var startedElevated = isRunningAsRoot()

// Paths holds all application directory paths
type Paths struct {
	// Config is the user-editable configuration directory.
	Config string
	// Data is the app-managed data directory.
	Data string
	// Cache is the cache directory.
	Cache string
	// Backup is the backup directory.
	Backup string
	// Log is the log directory.
	Log string
	// PID is the PID file path.
	PID string
}

// GetDefaultPaths returns the default paths based on OS and user privileges.
//
// For root/Administrator:
//   - Linux:   /etc/webappsgo/caslink, /var/lib/webappsgo/caslink, /var/log/webappsgo/caslink
//   - Windows: C:\ProgramData\webappsgo\caslink
//   - macOS:   /Library/Application Support/webappsgo/caslink
//
// For regular users:
//   - Linux:   ~/.config/webappsgo/caslink, ~/.local/share/webappsgo/caslink
//   - Windows: %APPDATA%\webappsgo\caslink
//   - macOS:   ~/Library/Application Support/webappsgo/caslink
func GetDefaultPaths(projectOrg, internalName string) *Paths {
	isRoot := isRunningAsRoot()

	switch runtime.GOOS {
	case "windows":
		return getWindowsPaths(projectOrg, internalName, isRoot)
	case "darwin":
		return getDarwinPaths(projectOrg, internalName, isRoot)
	case "freebsd", "openbsd", "netbsd":
		return getBSDPaths(projectOrg, internalName, isRoot)
	default:
		return getUnixPaths(projectOrg, internalName, isRoot)
	}
}

// IsSystemMode reports the privilege context captured at package startup.
func IsSystemMode() bool { return startedElevated }

// GetDatabaseDir resolves the SQLite directory from DATABASE_DIR or dataDir.
func GetDatabaseDir(dataDir string) string {
	if databaseDir := os.Getenv("DATABASE_DIR"); databaseDir != "" {
		return ExpandPath(databaseDir)
	}
	return filepath.Join(dataDir, "db")
}

// getUnixPaths returns the Linux paths for a privileged or regular user.
func getUnixPaths(projectOrg, internalName string, isRoot bool) *Paths {
	if isRoot {
		// Root paths (system-wide)
		base := filepath.Join("/var/lib", projectOrg, internalName)
		return &Paths{
			Config: filepath.Join("/etc", projectOrg, internalName),
			Data:   base,
			Cache:  filepath.Join("/var/cache", projectOrg, internalName),
			Backup: filepath.Join("/mnt/Backups", projectOrg, internalName),
			Log:    filepath.Join("/var/log", projectOrg, internalName),
			PID:    filepath.Join("/var/run", projectOrg, internalName, internalName+".pid"),
		}
	}

	// User paths (XDG Base Directory Specification)
	homeDir := getHomeDir()
	configDir := getEnvOrDefault("XDG_CONFIG_HOME", filepath.Join(homeDir, ".config"))
	dataDir := getEnvOrDefault("XDG_DATA_HOME", filepath.Join(homeDir, ".local", "share"))
	cacheDir := getEnvOrDefault("XDG_CACHE_HOME", filepath.Join(homeDir, ".cache"))

	base := filepath.Join(dataDir, projectOrg, internalName)

	return &Paths{
		Config: filepath.Join(configDir, projectOrg, internalName),
		Data:   base,
		Cache:  filepath.Join(cacheDir, projectOrg, internalName),
		Backup: filepath.Join(dataDir, "Backups", projectOrg, internalName),
		Log:    filepath.Join(homeDir, ".local", "log", projectOrg, internalName),
		PID:    filepath.Join(base, internalName+".pid"),
	}
}

// getBSDPaths returns FreeBSD, OpenBSD, and NetBSD paths.
func getBSDPaths(projectOrg, internalName string, isRoot bool) *Paths {
	if isRoot {
		base := filepath.Join("/var/db", projectOrg, internalName)
		return &Paths{
			Config: filepath.Join("/usr/local/etc", projectOrg, internalName),
			Data:   base,
			Cache:  filepath.Join("/var/cache", projectOrg, internalName),
			Backup: filepath.Join("/var/backups", projectOrg, internalName),
			Log:    filepath.Join("/var/log", projectOrg, internalName),
			PID:    filepath.Join("/var/run", projectOrg, internalName, internalName+".pid"),
		}
	}

	homeDir := getHomeDir()
	configDir := getEnvOrDefault("XDG_CONFIG_HOME", filepath.Join(homeDir, ".config"))
	dataDir := getEnvOrDefault("XDG_DATA_HOME", filepath.Join(homeDir, ".local", "share"))
	cacheDir := getEnvOrDefault("XDG_CACHE_HOME", filepath.Join(homeDir, ".cache"))
	base := filepath.Join(dataDir, projectOrg, internalName)

	return &Paths{
		Config: filepath.Join(configDir, projectOrg, internalName),
		Data:   base,
		Cache:  filepath.Join(cacheDir, projectOrg, internalName),
		Backup: filepath.Join(dataDir, "Backups", projectOrg, internalName),
		Log:    filepath.Join(homeDir, ".local", "log", projectOrg, internalName),
		PID:    filepath.Join(base, internalName+".pid"),
	}
}

// getDarwinPaths returns paths for macOS
func getDarwinPaths(projectOrg, internalName string, isRoot bool) *Paths {
	if isRoot {
		// Root paths (system-wide)
		base := filepath.Join("/Library/Application Support", projectOrg, internalName)
		return &Paths{
			Config: base,
			Data:   filepath.Join(base, "data"),
			Cache:  filepath.Join("/Library/Caches", projectOrg, internalName),
			Backup: filepath.Join("/Library/Backups", projectOrg, internalName),
			Log:    filepath.Join("/Library/Logs", projectOrg, internalName),
			PID:    filepath.Join("/var/run", projectOrg, internalName, internalName+".pid"),
		}
	}

	// User paths
	homeDir := getHomeDir()
	base := filepath.Join(homeDir, "Library/Application Support", projectOrg, internalName)

	return &Paths{
		Config: base,
		Data:   base,
		Cache:  filepath.Join(homeDir, "Library/Caches", projectOrg, internalName),
		Backup: filepath.Join(homeDir, "Library/Backups", projectOrg, internalName),
		Log:    filepath.Join(homeDir, "Library/Logs", projectOrg, internalName),
		PID:    filepath.Join(base, internalName+".pid"),
	}
}

// getWindowsPaths returns paths for Windows
func getWindowsPaths(projectOrg, internalName string, isRoot bool) *Paths {
	if isRoot {
		// Administrator paths (system-wide)
		programData := getEnvOrDefault("ProgramData", "C:\\ProgramData")
		base := filepath.Join(programData, projectOrg, internalName)

		return &Paths{
			Config: base,
			Data:   filepath.Join(base, "data"),
			Cache:  filepath.Join(base, "cache"),
			Backup: filepath.Join(programData, "Backups", projectOrg, internalName),
			Log:    filepath.Join(base, "logs"),
			PID:    filepath.Join(base, internalName+".pid"),
		}
	}

	// User paths
	appData := getEnvOrDefault("APPDATA", filepath.Join(getHomeDir(), "AppData", "Roaming"))
	localAppData := getEnvOrDefault("LOCALAPPDATA", filepath.Join(getHomeDir(), "AppData", "Local"))
	base := filepath.Join(appData, projectOrg, internalName)
	dataBase := filepath.Join(localAppData, projectOrg, internalName)

	return &Paths{
		Config: base,
		Data:   dataBase,
		Cache:  filepath.Join(dataBase, "cache"),
		Backup: filepath.Join(localAppData, "Backups", projectOrg, internalName),
		Log:    filepath.Join(dataBase, "logs"),
		PID:    filepath.Join(dataBase, internalName+".pid"),
	}
}

// isRunningAsRoot returns true if running as root/Administrator
func isRunningAsRoot() bool {
	if runtime.GOOS == "windows" {
		return isWindowsElevated()
	}

	// On Unix-like systems, check if UID is 0
	return os.Geteuid() == 0
}

// GetBackupDir resolves an explicit flag, BACKUP_DIR, or a platform default.
func GetBackupDir(flagValue, dataDir string) string {
	if flagValue != "" {
		return flagValue
	}
	if envValue := os.Getenv("BACKUP_DIR"); envValue != "" {
		return envValue
	}
	return GetDefaultBackupDir(dataDir)
}

// GetDefaultBackupDir returns the platform backup path without consulting
// BACKUP_DIR, allowing callers to preserve startup environment precedence.
func GetDefaultBackupDir(dataDir string) string {
	return getBackupDir(dataDir, startedElevated, systemBackupDir())
}

// GetProjectTempRoot returns the stable OS-temp root reserved for caslink runs.
func GetProjectTempRoot() (string, error) {
	if root := os.Getenv("PROJECT_TMP_DIR"); root != "" {
		if err := os.MkdirAll(root, 0o700); err != nil {
			return "", fmt.Errorf("create project temp root: %w", err)
		}
		return root, nil
	}
	base := os.Getenv("TMPDIR")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home directory for temp root: %w", err)
		}
		base = filepath.Join(home, ".local", "tmp")
	}
	root := filepath.Join(base, projectOrg, projectName)
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", fmt.Errorf("create project temp root: %w", err)
	}
	return root, nil
}

func getBackupDir(dataDir string, elevated bool, systemDir string) string {
	if isWritable(systemDir) {
		return systemDir
	}
	if elevated {
		return filepath.Join(dataDir, "backup")
	}
	return userBackupDir()
}

func systemBackupDir() string {
	base := "/mnt/Backups"
	switch runtime.GOOS {
	case "darwin":
		base = "/Library/Backups"
	case "windows":
		base = getEnvOrDefault("ProgramData", `C:\\ProgramData`) + string(filepath.Separator) + "Backups"
	case "freebsd", "openbsd", "netbsd":
		base = "/var/backups"
	}
	return filepath.Join(base, projectOrg, projectName)
}

func userBackupDir() string {
	home := getHomeDir()
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(home, "Library", "Backups", projectOrg, projectName)
	case "windows":
		local := getEnvOrDefault("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
		return filepath.Join(local, "Backups", projectOrg, projectName)
	default:
		return filepath.Join(home, ".local", "share", "Backups", projectOrg, projectName)
	}
}

func isWritable(path string) bool {
	parent := filepath.Dir(path)
	info, err := os.Stat(parent)
	if err != nil || !info.IsDir() {
		return false
	}
	testFile, err := os.CreateTemp(parent, ".write_test_"+strconv.FormatInt(time.Now().UnixNano(), 36)+"-")
	if err != nil {
		return false
	}
	name := testFile.Name()
	if err := testFile.Close(); err != nil {
		_ = os.Remove(name)
		return false
	}
	return os.Remove(name) == nil
}

// getHomeDir returns the user's home directory
func getHomeDir() string {
	if home := os.Getenv("HOME"); home != "" {
		return home
	}

	if runtime.GOOS == "windows" {
		if userProfile := os.Getenv("USERPROFILE"); userProfile != "" {
			return userProfile
		}
		if homeDrive := os.Getenv("HOMEDRIVE"); homeDrive != "" {
			if homePath := os.Getenv("HOMEPATH"); homePath != "" {
				return filepath.Join(homeDrive, homePath)
			}
		}
	}

	// Fallback: try to get home from user package
	if currentUser, err := user.Current(); err == nil {
		return currentUser.HomeDir
	}

	// Last resort: use /tmp on Unix, C:\Windows\Temp on Windows
	if runtime.GOOS == "windows" {
		return "C:\\Windows\\Temp"
	}
	return "/tmp"
}

// getEnvOrDefault returns the value of an environment variable or a default value
func getEnvOrDefault(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

// EnsureDir creates a directory with appropriate permissions if it doesn't exist
func EnsureDir(path string) error {
	_, err := EnsureDirectory(path)
	return err
}

// EnsurePIDFile creates the directory for a PID file if it doesn't exist
func EnsurePIDFile(pidPath string) error {
	dir := filepath.Dir(pidPath)
	return EnsureDir(dir)
}

// CleanupApplicationTempFiles removes only stale, app-owned regular files
// beneath the application's cache temporary directory.
func CleanupApplicationTempFiles(root string, now time.Time) (int, error) {
	if strings.TrimSpace(root) == "" {
		return 0, fmt.Errorf("application temporary directory is empty")
	}
	absoluteRoot, err := filepath.Abs(root)
	if err != nil {
		return 0, fmt.Errorf("resolve application temporary directory: %w", err)
	}
	rootInfo, err := os.Lstat(absoluteRoot)
	if err != nil {
		return 0, fmt.Errorf("inspect application temporary directory %s: %w", absoluteRoot, err)
	}
	if !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return 0, fmt.Errorf("application temporary path %s is not a real directory", absoluteRoot)
	}
	removed := 0
	err = filepath.WalkDir(absoluteRoot, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == absoluteRoot || entry.Type()&os.ModeSymlink != 0 || entry.IsDir() {
			return nil
		}
		relative, err := filepath.Rel(absoluteRoot, path)
		if err != nil {
			return err
		}
		if relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return fmt.Errorf("temporary cleanup path escaped %s", absoluteRoot)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || !strings.HasPrefix(filepath.Base(path), projectName+"-") || now.Sub(info.ModTime()) <= 24*time.Hour {
			return nil
		}
		if err := os.Remove(path); err != nil {
			return err
		}
		removed++
		return nil
	})
	if err != nil {
		return removed, fmt.Errorf("clean application temporary files in %s: %w", absoluteRoot, err)
	}
	return removed, nil
}

// ExpandPath expands ~ and environment variables in a path
func ExpandPath(path string) string {
	// Expand ~
	if len(path) > 0 && path[0] == '~' {
		homeDir := getHomeDir()
		if len(path) == 1 {
			return homeDir
		}
		return filepath.Join(homeDir, path[1:])
	}

	// Expand environment variables
	return os.ExpandEnv(path)
}
