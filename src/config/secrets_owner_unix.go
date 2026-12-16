//go:build !windows

package config

import (
	"fmt"
	"os"
	"syscall"
)

func preservePrivateFileOwner(path string, owner os.FileInfo) error {
	stat, ok := owner.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("read ownership for private file %s", path)
	}
	if err := os.Chown(path, int(stat.Uid), int(stat.Gid)); err != nil {
		return fmt.Errorf("preserve ownership for private file %s: %w", path, err)
	}
	return nil
}
