//go:build !windows

package handler

import (
	"fmt"
	"os"
	"syscall"
)

func validateSAMLPrivateKeyFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect SAML private key %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("SAML private key %s must be a regular non-symlink file", path)
	}
	if info.Mode().Perm() != 0600 {
		return fmt.Errorf("SAML private key %s must have mode 0600", path)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || uint32(stat.Uid) != uint32(os.Geteuid()) {
		return fmt.Errorf("SAML private key %s must be owned by the service user", path)
	}
	return nil
}
