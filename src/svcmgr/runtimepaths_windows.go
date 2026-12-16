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
	privateDirs := []string{
		filepath.Join(configDir, "ssl"), filepath.Join(configDir, "tor"),
		filepath.Join(configDir, "server.d"), filepath.Join(configDir, "assets"), filepath.Join(configDir, "i2p"),
		filepath.Join(dataDir, "security"), filepath.Join(dataDir, "tor"), filepath.Join(dataDir, "tor", "site"),
		filepath.Join(dataDir, "i2p"), databaseDir,
	}
	for _, path := range privateDirs {
		if err := os.MkdirAll(path, 0700); err != nil {
			return false, fmt.Errorf("create private runtime directory %s: %w", path, err)
		}
	}
	if !paths.IsSystemMode() {
		return false, nil
	}
	for _, path := range append([]string{configDir}, privateDirs...) {
		if err := setPrivateACL(path, true); err != nil {
			return false, err
		}
	}
	for _, path := range []string{filepath.Join(configDir, "server.yml"), filepath.Join(configDir, "secrets.yml"), filepath.Join(configDir, "setup_token.txt")} {
		if _, err := os.Lstat(path); os.IsNotExist(err) {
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
