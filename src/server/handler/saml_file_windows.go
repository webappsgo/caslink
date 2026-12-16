//go:build windows

package handler

import (
	"fmt"
	"os"
)

func validateSAMLPrivateKeyFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect SAML private key %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("SAML private key %s must be a regular non-symlink file", path)
	}
	return nil
}
