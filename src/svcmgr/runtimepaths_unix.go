//go:build !windows

package svcmgr

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/webappsgo/caslink/src/config"
)

// PrepareSAMLProviderPaths repairs configured operator key permissions before
// the server drops privileges. Invalid or missing paths are handled per provider.
func PrepareSAMLProviderPaths(configDir string, providers []config.SAMLProvider) {
	var serviceUID, serviceGID int
	serviceAccount, lookupErr := user.Lookup("caslink")
	if lookupErr == nil {
		serviceUID, _ = strconv.Atoi(serviceAccount.Uid)
		serviceGID, _ = strconv.Atoi(serviceAccount.Gid)
	}
	for _, provider := range providers {
		if !provider.IsEnabled() || strings.TrimSpace(provider.SPKeyPath) == "" {
			continue
		}
		path, err := config.ResolveSAMLProviderPath(configDir, provider.SPKeyPath)
		if err != nil {
			continue
		}
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if err := os.Chmod(path, 0600); err != nil {
			fmt.Fprintf(os.Stderr, "WARN: SAML provider %s private key %s permissions could not be repaired: %v\n", provider.Name, path, err)
			continue
		}
		if os.Geteuid() == 0 && lookupErr == nil {
			if err := os.Chown(path, serviceUID, serviceGID); err != nil {
				fmt.Fprintf(os.Stderr, "WARN: SAML provider %s private key %s ownership could not be repaired: %v\n", provider.Name, path, err)
			}
		}
	}
}

// PrepareRuntimePaths creates service-owned runtime paths and fixes ownership
// before the daemon drops root privileges. Backup contents are never traversed.
func PrepareRuntimePaths(configDir, dataDir, cacheDir, logDir, backupDir, pidFile, databaseDir string) error {
	_, err := PrepareRuntimePathsWithAuditGroup(configDir, dataDir, cacheDir, logDir, backupDir, pidFile, databaseDir, "")
	return err
}

// PrepareRuntimePathsWithAuditGroup applies the system audit group before privilege drop.
func PrepareRuntimePathsWithAuditGroup(configDir, dataDir, cacheDir, logDir, backupDir, pidFile, databaseDir, auditGroupName string, auditFilenames ...string) (bool, error) {
	auditFilename := "audit.log"
	if len(auditFilenames) > 0 && config.ValidAuditLogFilename(auditFilenames[0]) {
		auditFilename = auditFilenames[0]
	}
	if databaseDir == "" {
		databaseDir = filepath.Join(dataDir, "db")
	}
	if os.Geteuid() != 0 {
		if err := os.Chmod(logDir, 0700); err != nil {
			return false, fmt.Errorf("protect user log directory %s: %w", logDir, err)
		}
		if err := setAuditLogFileMode(logDir, auditFilename, nil, -1, 0600); err != nil {
			return false, err
		}
		return false, enforcePrivatePaths(configDir, dataDir, databaseDir, nil)
	}
	account, err := user.Lookup("caslink")
	if err != nil {
		if err := ensureRuntimeServiceUser(dataDir); err != nil {
			return false, fmt.Errorf("create caslink service user: %w", err)
		}
		account, err = user.Lookup("caslink")
		if err != nil {
			return false, fmt.Errorf("lookup caslink service user after creation: %w", err)
		}
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		return false, fmt.Errorf("parse caslink uid: %w", err)
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil {
		return false, fmt.Errorf("parse caslink gid: %w", err)
	}
	owner := pathOwner{uid: uid, gid: gid}
	auditGroupGID := -1
	auditGroupName = strings.TrimSpace(auditGroupName)
	if auditGroupName != "" {
		group, lookupErr := user.LookupGroup(auditGroupName)
		if lookupErr != nil {
			fmt.Fprintf(os.Stderr, "WARN: unknown audit log group %q; keeping %s private\n", auditGroupName, auditFilename)
		} else if parsedGID, parseErr := strconv.Atoi(group.Gid); parseErr != nil {
			fmt.Fprintf(os.Stderr, "WARN: invalid audit log group %q; keeping %s private\n", auditGroupName, auditFilename)
		} else {
			auditGroupGID = parsedGID
		}
	}
	privatePaths := runtimePrivatePaths(configDir, dataDir, databaseDir)
	for _, path := range []string{configDir, dataDir, cacheDir, logDir, filepath.Dir(pidFile)} {
		if path == "" {
			continue
		}
		if err := os.MkdirAll(path, 0755); err != nil {
			return false, fmt.Errorf("create runtime directory %s: %w", path, err)
		}
		if err := owner.tree(path, false, append([]string{backupDir, filepath.Join(logDir, auditFilename)}, privatePaths...)...); err != nil {
			return false, err
		}
	}
	if auditGroupGID < 0 {
		if err := setAuditLogFileMode(logDir, auditFilename, &owner, gid, 0600); err != nil {
			return false, err
		}
	}
	if backupDir != "" {
		if err := os.MkdirAll(backupDir, 0755); err != nil {
			// The post-drop write probe logs the single backup failure.
		} else {
			if err := owner.chown(backupDir); err != nil {
				fmt.Fprintf(os.Stderr, "WARN: cannot set backup directory ownership for %s: %v\n", backupDir, err)
			}
			if info, err := os.Lstat(backupDir); err == nil && info.Mode()&os.ModeSymlink == 0 {
				if err := os.Chmod(backupDir, 0755); err != nil {
					fmt.Fprintf(os.Stderr, "WARN: cannot set backup directory mode for %s: %v\n", backupDir, err)
				}
			} else if err != nil {
				fmt.Fprintf(os.Stderr, "WARN: cannot set backup directory mode for %s: %v\n", backupDir, err)
			}
		}
	}
	if auditGroupGID >= 0 {
		logInfo, err := os.Lstat(logDir)
		if err != nil {
			return false, fmt.Errorf("inspect audit log directory %s: %w", logDir, err)
		}
		if !logInfo.IsDir() || logInfo.Mode()&os.ModeSymlink != 0 {
			return false, fmt.Errorf("audit log directory %s is not a real directory", logDir)
		}
		if err := os.Chown(logDir, uid, auditGroupGID); err != nil {
			return false, fmt.Errorf("set audit log directory group %s: %w", logDir, err)
		}
		if err := setAuditLogFileMode(logDir, auditFilename, &owner, auditGroupGID, 0640); err != nil {
			return false, err
		}
		if err := os.Chmod(logDir, os.ModeSetgid|0750); err != nil {
			return false, fmt.Errorf("set audit log directory permissions %s: %w", logDir, err)
		}
		logInfo, err = os.Stat(logDir)
		if err != nil {
			return false, fmt.Errorf("verify audit log directory %s: %w", logDir, err)
		}
		if logInfo.Mode().Perm() != 0750 || logInfo.Mode()&os.ModeSetgid == 0 {
			return false, fmt.Errorf("audit log directory %s did not retain mode 02750 (got %s, owner %v)", logDir, logInfo.Mode(), logInfo.Sys())
		}
		if err := enforcePrivatePaths(configDir, dataDir, databaseDir, &owner); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, enforcePrivatePaths(configDir, dataDir, databaseDir, &owner)
}

func setAuditLogFileMode(logDir, auditFilename string, owner *pathOwner, gid int, mode os.FileMode) error {
	path := filepath.Join(logDir, auditFilename)
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		file, createErr := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_APPEND|os.O_RDWR, mode)
		if errors.Is(createErr, os.ErrExist) {
			info, err = os.Lstat(path)
		} else if createErr != nil {
			return fmt.Errorf("create audit log %s: %w", path, createErr)
		} else {
			if closeErr := file.Close(); closeErr != nil {
				return fmt.Errorf("close new audit log %s: %w", path, closeErr)
			}
			info, err = os.Lstat(path)
		}
	}
	if err != nil {
		return fmt.Errorf("inspect audit log %s: %w", path, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("audit log %s is not a regular file", path)
	}
	if owner != nil {
		if err := os.Chown(path, owner.uid, gid); err != nil {
			return fmt.Errorf("set audit log ownership %s: %w", path, err)
		}
	}
	if err := os.Chmod(path, mode); err != nil {
		return fmt.Errorf("set audit log permissions %s: %w", path, err)
	}
	return nil
}

func enforcePrivatePaths(configDir, dataDir, databaseDir string, owner *pathOwner) error {
	databaseParent := filepath.Dir(databaseDir)
	if databaseDir != "" && databaseParent != "." && databaseParent != string(filepath.Separator) {
		if err := os.MkdirAll(databaseParent, 0755); err != nil {
			return fmt.Errorf("create database parent directory %s: %w", databaseParent, err)
		}
		info, err := os.Lstat(databaseParent)
		if err != nil {
			return fmt.Errorf("inspect database parent directory %s: %w", databaseParent, err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("database parent path %s is not a real directory (mode %s)", databaseParent, info.Mode())
		}
		if err := os.Chmod(databaseParent, info.Mode().Perm()|0111); err != nil {
			return fmt.Errorf("make database parent directory traversable %s: %w", databaseParent, err)
		}
	}
	privateDirs := runtimePrivateDirs(configDir, dataDir, databaseDir)
	for _, path := range privateDirs {
		if err := os.MkdirAll(path, 0700); err != nil {
			return fmt.Errorf("create private runtime directory %s: %w", path, err)
		}
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("inspect private runtime directory %s: %w", path, err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("private runtime path %s is not a real directory (mode %s)", path, info.Mode())
		}
		if owner != nil {
			if err := owner.tree(path, true); err != nil {
				return err
			}
		} else if err := enforcePrivateTree(path); err != nil {
			return err
		}
	}
	for _, path := range []string{filepath.Join(configDir, "server.yml"), filepath.Join(configDir, "secrets.yml"), filepath.Join(configDir, "setup_token.txt")} {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect private runtime file %s: %w", path, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("private runtime file %s is not a regular file (mode %s)", path, info.Mode())
		}
		if owner != nil {
			if err := owner.chown(path); err != nil {
				return fmt.Errorf("set runtime file ownership %s: %w", path, err)
			}
		}
		if err := os.Chmod(path, 0600); err != nil {
			return fmt.Errorf("protect runtime file %s: %w", path, err)
		}
	}
	return nil
}

func runtimePrivateDirs(configDir, dataDir, databaseDir string) []string {
	return []string{
		filepath.Join(configDir, "ssl"), filepath.Join(configDir, "tor"),
		filepath.Join(configDir, "server.d"), filepath.Join(configDir, "assets"), filepath.Join(configDir, "i2p"),
		filepath.Join(dataDir, "security"), filepath.Join(dataDir, "tor"), filepath.Join(dataDir, "tor", "site"), filepath.Join(dataDir, "i2p"), databaseDir,
	}
}

func runtimePrivatePaths(configDir, dataDir, databaseDir string) []string {
	paths := runtimePrivateDirs(configDir, dataDir, databaseDir)
	return append(paths,
		filepath.Join(configDir, "server.yml"),
		filepath.Join(configDir, "secrets.yml"),
		filepath.Join(configDir, "setup_token.txt"),
	)
}

func enforcePrivateTree(root string) error {
	return filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("inspect private runtime path %s: %w", path, walkErr)
		}
		if entry.Type()&os.ModeSymlink != 0 {
			if err := validatePrivateSymlink(root, path); err != nil {
				return err
			}
			return nil
		}
		mode := os.FileMode(0600)
		if entry.IsDir() {
			mode = 0700
		} else if !entry.Type().IsRegular() {
			return fmt.Errorf("private runtime path %s is not a regular file or directory (mode %s)", path, entry.Type())
		}
		if err := os.Chmod(path, mode); err != nil {
			return fmt.Errorf("protect private runtime path %s: %w", path, err)
		}
		return nil
	})
}

func validatePrivateSymlink(root, path string) error {
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return fmt.Errorf("resolve private directory %s: %w", root, err)
	}
	resolvedPath, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("resolve private symlink %s: %w", path, err)
	}
	relative, err := filepath.Rel(resolvedRoot, resolvedPath)
	if err != nil {
		return fmt.Errorf("validate private symlink %s: %w", path, err)
	}
	if relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		return fmt.Errorf("private symlink %s resolves outside %s", path, root)
	}
	return nil
}

// CheckBackupWritable probes the configured backup directory as the running service identity.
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
		return fmt.Errorf("close write probe: %w", err)
	}
	if err := os.Remove(name); err != nil {
		return fmt.Errorf("remove write probe %s: %w", name, err)
	}
	return nil
}

type pathOwner struct{ uid, gid int }

func (o pathOwner) chown(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return os.Lchown(path, o.uid, o.gid)
	}
	return os.Chown(path, o.uid, o.gid)
}

func (o pathOwner) tree(root string, private bool, excludedPaths ...string) error {
	excluded := make(map[string]struct{}, len(excludedPaths))
	for _, path := range excludedPaths {
		if path == "" {
			continue
		}
		clean, err := filepath.Abs(filepath.Clean(path))
		if err != nil {
			return err
		}
		excluded[clean] = struct{}{}
	}
	return filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("inspect runtime path %s: %w", path, walkErr)
		}
		clean, err := filepath.Abs(filepath.Clean(path))
		if err != nil {
			return err
		}
		if _, skip := excluded[clean]; skip {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if err := o.chown(path); err != nil {
			return fmt.Errorf("set runtime path ownership %s: %w", path, err)
		}
		if entry.Type()&os.ModeSymlink != 0 {
			if private {
				if err := validatePrivateSymlink(root, path); err != nil {
					return err
				}
			}
			return nil
		}
		mode := os.FileMode(0644)
		if entry.IsDir() {
			mode = 0755
		}
		if private {
			mode = 0600
			if entry.IsDir() {
				mode = 0700
			}
		}
		if err := os.Chmod(path, mode); err != nil {
			return fmt.Errorf("set runtime path mode %s: %w", path, err)
		}
		return nil
	})
}
