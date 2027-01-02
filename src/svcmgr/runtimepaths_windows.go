//go:build windows

package svcmgr

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/paths"
)

// PrepareSAMLProviderPaths protects configured operator private keys with the
// same Windows ACL used for other private runtime files.
func PrepareSAMLProviderPaths(configDir string, providers []config.SAMLProvider) {
	for _, provider := range providers {
		if !provider.IsEnabled() || strings.TrimSpace(provider.SPKeyPath) == "" {
			continue
		}
		path, err := config.ResolveSAMLProviderPath(configDir, provider.SPKeyPath)
		if err != nil {
			continue
		}
		info, err := os.Lstat(path)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			continue
		}
		if err := setPrivateACL(path, false); err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: SAML provider %s private key %s permissions could not be repaired: %v\n", provider.Name, path, err)
		}
	}
}

// PrepareRuntimePaths applies the protected system ACLs before private data is read.
func PrepareRuntimePaths(configDir, dataDir, cacheDir, logDir, backupDir, pidFile, databaseDir string) error {
	_, err := PrepareRuntimePathsWithAuditGroup(configDir, dataDir, cacheDir, logDir, backupDir, pidFile, databaseDir, "")
	return err
}

// PrepareRuntimePathsWithAuditGroup keeps Unix group permissions unsupported on Windows.
func PrepareRuntimePathsWithAuditGroup(configDir, dataDir, cacheDir, logDir, backupDir, pidFile, databaseDir, _ string, _ ...string) (bool, error) {
	if databaseDir == "" {
		databaseDir = filepath.Join(dataDir, "db")
	}
	for name, path := range map[string]*string{"config": &configDir, "data": &dataDir, "cache": &cacheDir, "log": &logDir, "database": &databaseDir} {
		resolved, resolveErr := paths.ResolveDirectory(*path)
		if resolveErr != nil {
			return false, fmt.Errorf("resolve %s runtime directory: %w", name, resolveErr)
		}
		if filepath.Clean(*path) != resolved {
			fmt.Fprintf(os.Stderr, "INFO: resolved app path %s -> %s\n", *path, resolved)
		}
		*path = resolved
	}
	cacheTempDir, err := paths.ResolveDirectory(filepath.Join(cacheDir, "tmp"))
	if err != nil {
		return false, fmt.Errorf("resolve cache temporary directory: %w", err)
	}
	if filepath.Clean(filepath.Join(cacheDir, "tmp")) != cacheTempDir {
		fmt.Fprintf(os.Stderr, "INFO: resolved app path %s -> %s\n", filepath.Join(cacheDir, "tmp"), cacheTempDir)
	}
	if err := os.MkdirAll(cacheTempDir, 0700); err != nil {
		return false, fmt.Errorf("create cache temporary directory %s: %w", cacheTempDir, err)
	}
	if backupDir != "" {
		resolved, resolveErr := paths.ResolveDirectory(backupDir)
		if resolveErr == nil {
			if filepath.Clean(backupDir) != resolved {
				fmt.Fprintf(os.Stderr, "INFO: resolved app path %s -> %s\n", backupDir, resolved)
			}
			backupDir = resolved
		}
	}
	if pidFile != "" {
		resolved, resolveErr := paths.ResolveRegularFile(pidFile)
		if resolveErr != nil {
			return false, fmt.Errorf("resolve PID file %s: %w", pidFile, resolveErr)
		}
		pidFile = resolved
	}
	privateDirs := []string{
		filepath.Join(configDir, "ssl"), filepath.Join(configDir, "tor"),
		filepath.Join(configDir, "server.d"), filepath.Join(configDir, "assets"), filepath.Join(configDir, "i2p"),
		filepath.Join(dataDir, "assets"), filepath.Join(dataDir, "security"), filepath.Join(dataDir, "tor"), filepath.Join(dataDir, "tor", "site"),
		filepath.Join(dataDir, "i2p"), databaseDir,
	}
	resolvedPrivateDirs := make([]string, 0, len(privateDirs))
	for _, appPath := range privateDirs {
		path, err := paths.ResolveDirectory(appPath)
		if err != nil {
			return false, fmt.Errorf("resolve private runtime directory %s: %w", appPath, err)
		}
		if filepath.Clean(appPath) != path {
			fmt.Fprintf(os.Stderr, "INFO: resolved app path %s -> %s\n", appPath, path)
		}
		if err := os.MkdirAll(path, 0700); err != nil {
			return false, fmt.Errorf("create private runtime directory %s: %w", path, err)
		}
		info, err := os.Stat(path)
		if err != nil || !info.IsDir() {
			return false, fmt.Errorf("private runtime path %s must be a directory", path)
		}
		resolvedPrivateDirs = append(resolvedPrivateDirs, path)
	}
	if !paths.IsSystemMode() {
		return false, nil
	}
	for _, path := range append([]string{configDir}, resolvedPrivateDirs...) {
		if err := setPrivateACL(path, true); err != nil {
			return false, err
		}
	}
	for _, appPath := range []string{filepath.Join(configDir, "server.yml"), filepath.Join(configDir, "secrets.yml"), filepath.Join(configDir, "setup_token.txt")} {
		path, err := paths.ResolveRegularFile(appPath)
		if err != nil {
			return false, fmt.Errorf("resolve private runtime file %s: %w", appPath, err)
		}
		if filepath.Clean(appPath) != path {
			fmt.Fprintf(os.Stderr, "INFO: resolved app path %s -> %s\n", appPath, path)
		}
		if _, err := os.Stat(path); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return false, fmt.Errorf("inspect private runtime file %s: %w", path, err)
		}
		if err := setPrivateACL(path, false); err != nil {
			return false, err
		}
	}
	return false, nil
}

func setPrivateACL(path string, directory bool) error {
	inheritance := ""
	serviceACE := "F"
	if directory {
		inheritance = "(OI)(CI)"
	}
	args := []string{path, "/inheritance:r", "/grant:r",
		"NT SERVICE\\caslink:" + inheritance + serviceACE,
		"NT AUTHORITY\\SYSTEM:" + inheritance + serviceACE,
		"BUILTIN\\Administrators:" + inheritance + serviceACE,
	}
	if output, err := exec.Command("icacls", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("protect private runtime path %s with system ACL: %w: %s", path, err, strings.TrimSpace(string(output)))
	}
	return nil
}

// CheckBackupWritable probes the configured backup directory.
func CheckBackupWritable(path string) error {
	file, err := os.CreateTemp(path, ".write-test-*")
	if err != nil {
		info, statErr := os.Stat(path)
		if statErr == nil {
			return fmt.Errorf("owner %v mode %04o: %w", info.Sys(), info.Mode().Perm(), err)
		}
		return fmt.Errorf("cannot inspect directory: %w (write probe: %v)", statErr, err)
	}
	name := file.Name()
	if err := file.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	return os.Remove(name)
}
